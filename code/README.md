# Formal-TCPIP Library & Generated C

## 1. Dual-Stack TCP/IP (v4+v6) Library Layout (`code/`)

[generated/stack/](generated/stack/) is generated directly from
`model/tcpip-stack-system.json` and the 18 IR `0.6` modules via `Formal-Spec-Agent`
`system-codegen` (`fsa-system-v1` + `c99-lib-v1`), pinned in
[stack_framework.json](stack_framework.json) (`1fbbc9264f397236a82a2b65e66890c6bcc36f6f`):

- `include/`: public C/C++ headers (`extern "C"` guarded):
  - [include/tcpip_config.h](include/tcpip_config.h): compile-time profile header (`TCPIP_PROFILE_TINY` vs Standard Dual-Stack) overriding slot capacities, `bus_pool` size, and optional module toggles.
  - [include/tcpip_os_port.h](include/tcpip_os_port.h): OS, lock, condition/semaphore wait, monotonic clock, and thread port ABI isolating the core stack from OS/RTOS headers.
  - [include/host_runtime.h](include/host_runtime.h): protocol-agnostic runtime adapter, virtual Ethernet wire, PCAP capture, UDP loopback wire, and TAP interface declarations.
  - [include/tcpip_sock.h](include/tcpip_sock.h): thin BSD/POSIX-style dual-stack socket facade (`TCPIP_AF_INET` & `TCPIP_AF_INET6`, `TCPIP_TCP_NODELAY`, `TCPIP_SO_KEEPALIVE` / `KEEPIDLE` / `KEEPINTVL` / `KEEPCNT`, `TCPIP_IPV6_V6ONLY`) over `fsa_host_stack_t`.
- `src/`: OS-independent runtime and socket facade:
  - [src/host_runtime.c](src/host_runtime.c) and [src/tcpip_sock.c](src/tcpip_sock.c).
- `ports/`: selectable OS & wire port implementations:
  - [ports/nosys/tcpip_os_port_nosys.c](ports/nosys/tcpip_os_port_nosys.c): single-threaded / bare-metal (`FSA_HOST_NO_SYS=1`) port with clock callback hook.
  - [ports/posix/tcpip_os_port_posix.c](ports/posix/tcpip_os_port_posix.c) & [ports/posix/tcpip_wire_posix.c](ports/posix/tcpip_wire_posix.c): POSIX `pthread` actor mode (`FSA_HOST_NO_SYS=0`), `127.0.0.1` UDP loopback wire bridge, and Linux `/dev/net/tun` TAP bridge.
  - [ports/freertos/tcpip_os_port_freertos.c](ports/freertos/tcpip_os_port_freertos.c): standard FreeRTOS task/semaphore/queue port (`FSA_HOST_FREERTOS=1`).
- `generated/stack/`: generated C99 state machines (`fsa_lib_runtime.h`, `tcpip_stack.{h,c}`, and `fsa_*.{h,c}`).
- `tools/`: [tools/build_stack.py](tools/build_stack.py), [tools/regenerate_stack.py](tools/regenerate_stack.py), [tools/package_release.py](tools/package_release.py), and [tools/author_models.py](tools/author_models.py).
- `cmake/`: [cmake/FormalTCPIPConfig.cmake.in](cmake/FormalTCPIPConfig.cmake.in) for `find_package(FormalTCPIP)`.

CMake targets exported at the repository root: `FormalTCPIP::nosys` (`tcpip_stack_nosys`), `FormalTCPIP::posix` (`tcpip_stack_posix`), and optional `FormalTCPIP::freertos` (`-DTCPIP_ENABLE_FREERTOS=ON`), along with compatibility aliases `tcpip::nosys`, `tcpip::posix`, and `tcpip::freertos`.

```sh
python3 code/tools/build_stack.py --out /tmp/tcpip-stack-build --run-size-check --check-freertos
python3 code/tools/build_stack.py --out /tmp/tcpip-stack-tiny --tiny --run-size-check --check-freertos
python3 code/tools/regenerate_stack.py --framework ../Formal-Spec-Agent --verify
python3 code/tools/package_release.py --version 1.0.0 --out /tmp/formal-tcpip-release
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
