# Verification & Test Suites

```sh
python3 -m unittest discover -s tests -v
```

- **[test_case_study.py](test_case_study.py)**: Unchanged v1 conformance gate verifying repository layout and frozen v1 model/C SHA-256 digests (`fixture.json`, `example.in`, `expected.json`, `optimization-regression.json`), live v1 loopback demo, and Lean manifest integrity.
- **[test_generated_stack.py](test_generated_stack.py)** & **[stack_suite.c](stack_suite.c)**: End-to-end verification of the 14-module generated Dual-Stack C99 stack across Standard (`<= 340 KiB` RAM) & Tiny (`<= 56 KiB` RAM) profiles, `FSA_HOST_NO_SYS=1` (14 tests), multithreaded `FSA_HOST_NO_SYS=0` POSIX actor mode (15 tests), `-DFSA_STRICT=1` runtime invariant/contract checking, ASan+UBSan (`make stack-asan`), ThreadSanitizer (`make stack-tsan`), composition DAG proof, Cortex-M3 script integrity, and TAP compilation:
  - `sys_port`, `frame_pool`, and `stack_actor` live accounting invariants
  - ARP pending queue + resolution flush + timeout expiry, ICMP Echo, UDP Port Unreachable, and TCP RST
  - IPv4 2- and 3-fragment TX split + in-order & out-of-order RX reassembly + timeout
  - Multi-endpoint UDP (`bind`, `connect`, `send`, `sendto`, `close`)
  - 8 concurrent passive/active TCP connections, payload echo, and 4-way FIN / `TIME_WAIT` reclamation
  - Impaired-wire TCP chaos (SYN drop RTO, segment loss + 3-dupACK fast retransmit + out-of-order coalescing, zero-window persist probing + window updates, FIN retransmit)
  - TCP RFC 5681/6582 NewReno double-loss recovery, RFC 7323 Window Scale & Timestamps/RTT echo, and RFC 2018 SACK + 2-slot out-of-order coalescing
  - IPv4 multicast MAC `01:00:5e:...` & filter, RFC 2236 IGMPv2 Join/Query/Suppression/Leave, and 4-entry static LPM routing (`/16`, `/24`, `/32`)
  - 2 MiB TCP bulk transfer with exact byte-by-byte verification
  - DHCPv4 DORA lease auto-configuration + DNS `A`/`AAAA` resolution & timeout fallback
  - Lightweight BSD/POSIX-style socket facade (`tcpip_sock.h`) across `TCPIP_AF_INET` & `TCPIP_AF_INET6` TCP/UDP loopback + DNS resolve
  - IPv6 EUI-64 SLAAC & tentative DAD probe + conflict detection (`dad_state = 3`), RS/RA `/64` PIO binding, NDP NUD (`FREE -> INCOMPLETE -> REACHABLE -> STALE -> PROBE`) + retry eviction, ICMPv6 Echo & Port Unreachable, `/64`+`/128` LPM routes, and multicast group filtering
  - IPv6 `NH=44` 2-/3-fragment TX split + OOO RX reassembly + expiry, RFC 8201 Packet Too Big PMTU clamping (`[1280, mtu6]`), and RFC 8200 mandatory UDPv6 checksum check
- **[stack_fuzz.c](stack_fuzz.c)**: LibFuzzer + standalone mutated wire-frame fuzzer (`make stack-fuzz`) compiled with `-DFSA_STRICT=1 -fsanitize=address,undefined` across malformed ARP/IPv4/ICMP/IGMP/IPv6/ICMPv6/NDP/RA/Frag6/fragment/UDP/TCP+options/DHCP/DNS and random byte inputs.

Next: [demo](../demo/README.md).
