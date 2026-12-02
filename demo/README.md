# Demo, Live Captures & Benchmarks

## 1. 10-Module Stack Demos & Benchmarks (`stack_demo.py`, `tap_interop.py`, `stack_bench.c`)

- **Loopback PCAP & Benchmark**: Run two live instances of the generated C99 stack (`code/generated/stack/`) over `127.0.0.1` UDP sockets exercising DHCPv4 DORA, ARP, DNS A lookup, ICMP Echo, UDP echo, and two concurrent TCP streams, plus `-O2` throughput measurement:

```sh
python3 demo/stack_demo.py --out /tmp/tcpip-stack-demo
tcpdump -nn -r /tmp/tcpip-stack-demo/stack-live.pcap
make stack-bench OUT=/tmp/tcpip-stack-out
```

- **Linux Kernel TAP Interop (`stack_tap_demo.c`, `tap_interop.py`)**: Wire the generated stack + `tcpip_sock.h` directly to Linux `/dev/net/tun` (`fsa0` at `10.77.0.2/24` vs host `10.77.0.1/24`), verifying live kernel `ping`, UDP echo (`7007`), and `64 KiB` TCP stream echo (`8080`):

```sh
sudo python3 demo/tap_interop.py --out /tmp/tcpip-tap --require-tap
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
