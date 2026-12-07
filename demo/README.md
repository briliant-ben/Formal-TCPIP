# Formal-TCPIP Demos, Live Captures & Benchmarks

## 1. 18-Module Formal-TCPIP Demos, Bare-Metal MCU Check & Benchmarks (`stack_demo.py`, `cortex_m_check.py`, `tap_interop.py`, `http_tls_interop.py`, `stack_bench.c`)

- **Loopback PCAP & Benchmark**: Run two live instances of the generated C99 stack (`code/generated/stack/`) over `127.0.0.1` UDP sockets exercising DHCPv4 DORA, ARP, DNS A lookup, ICMP Echo, UDP echo, and two concurrent TCP streams, plus `-O2` throughput measurement:

```sh
python3 demo/stack_demo.py --out /tmp/tcpip-stack-demo
tcpdump -nn -r /tmp/tcpip-stack-demo/stack-live.pcap
make stack-bench OUT=/tmp/tcpip-stack-out
```

- **ARM Cortex-M3 Bare-Metal QEMU Self-Test (`cortex_m/`, `cortex_m_check.py`)**: Cross-compile the Tiny profile (`-DTCPIP_PROFILE_TINY=1`) for `cortex-m3` Thumb-2 `-Os`, enforce `.text <= 75 KiB` and `.data + .bss <= 64 KiB`, and run live loopback ARP/UDP/TCP echo + `FSA_STRICT=1` invariants under `qemu-system-arm -M mps2-an385`:

```sh
python3 demo/cortex_m_check.py --out /tmp/tcpip-cm3 --require-qemu
```

- **Isolated Linux `ip netns` + `/dev/net/tun` Dual-Stack TAP Interop (`stack_tap_demo.c`, `tap_interop.py`)**: Wire the generated stack + `tcpip_sock.h` inside a fresh Linux network namespace to `/dev/net/tun` (`fsa0` at `10.77.0.2/24` + `fd77::2/64` vs kernel `10.77.0.1/24` + `fd77::1/64`), verifying live kernel `ping`/`ping -6`, kernel-fragmented IPv4 (`mtu 1000`, `-s 1200`) & IPv6 (`mtu 1280`, `-s 1300`) echo through `ipv4_reass`/`ipv6_reass`, `ip neigh` MAC resolution, UDPv4/UDPv6 (including 1200B), `64 KiB` TCPv4/TCPv6 stream echo, and 4 concurrent dual-stack `16 KiB` TCP connections:

```sh
sudo python3 demo/tap_interop.py --out /tmp/tcpip-tap --require-tap --netns
```

- **Event-Driven HTTP/1.1 + OpenSSL TLS 1.2/1.3 Server & `curl` Interop (`stack_http_tls_demo.c`, `http_tls_interop.py`)**: Exercises HTTP/1.1 and OpenSSL `BIO_s_mem()` TLS 1.2/1.3 over IPv4 & IPv6 both via loopback (`--selftest`) and live `curl` in Linux `ip netns`:

```sh
make stack-http-tls OUT=/tmp/tcpip-stack-out
sudo python3 demo/http_tls_interop.py --out /tmp/tcpip-http-tls --require-tap --netns
```

## 2. Preserved v1 Live Prototype & Historical Recording (`live_demo.py`, `build_review.py`)

```sh
python3 demo/live_demo.py --out /tmp/tcpip-live-001
tcpdump -nn -v -r /tmp/tcpip-live-001/live-capture.pcap
python3 demo/build_review.py
```

[review.html](review.html), [capture.pcap](capture.pcap), [recording.zip](recording.zip),
and [provenance.json](provenance.json) preserve the original v1 Linux TAP capture and
trace viewer unchanged.
