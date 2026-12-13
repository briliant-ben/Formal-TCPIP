# Formal-TCPIP Verification & Test Suites

```sh
python3 -m unittest discover -s tests -v
```

- **[test_generated_stack.py](test_generated_stack.py)** & **[stack_suite.c](stack_suite.c)**: End-to-end verification of the 18-module Formal-TCPIP C99 stack across Standard (`<= 240 KiB` `.text`, `<= 384 KiB` RAM) & Tiny (`<= 115 KiB` `.text`, `<= 56 KiB` RAM) profiles, `FSA_HOST_NO_SYS=1` (44 tests), multithreaded `FSA_HOST_NO_SYS=0` POSIX actor mode (45 tests), C++17 `extern "C"` linkage, standalone release archive smoke checks, `-DFSA_STRICT=1` runtime invariant/contract checking, ASan+UBSan (`make stack-asan`), ThreadSanitizer (`make stack-tsan`), composition DAG proof, Cortex-M3 script integrity, and TAP compilation:
  - `sys_port`, `frame_pool`, and `stack_actor` live accounting invariants
  - ARP queue, GARP, RFC 5227 probe defense, ICMP Echo, Frag Needed PMTU, Type 5 Redirect, and Time Exceeded
  - IPv4 & IPv6 multi-fragment (>3 fragments, up to 8+ fragments / `6528` B OOO with 3 holding slots), RFC 1858/5722 overlap drop, and timeout
  - Multi-endpoint UDP, 8 concurrent TCP connections, impaired-wire TCP chaos, 2 MiB bulk transfer, NewReno/WScale/TS/3-SACK/4-OOO, Keepalive, Nagle/DelACK, RFC 5961 challenge ACKs, simultaneous open, listen backlog, and `IPV6_V6ONLY`
  - IPv4 IGMPv2 & LPM routes; IPv6 SLAAC/DAD, Dual-GUA/RDNSS, NDP NUD & Redirect, Extension Header walking & ParamProb, per-dest PMTU, MLDv2, and Stateless/Stateful DHCPv6
  - DHCPv4 DORA/Renew/Rebind/NAK/Release/Decline, DNS `A`/`AAAA`/`PTR`/`TXT`/`SRV` (compressed labels, CNAME-skip, NXDOMAIN, cache hit, `TC=1` DNS-over-TCP fallback), RFC 6762 mDNS + RFC 6763 DNS-SD (`224.0.0.251:5353` & `[ff02::fb]:5353`, `QU` bit, `TTL=0` goodbye)
  - Comprehensive BSD socket facade (`tcpip_sock.h`) positive & error/option paths (`SO_REUSEADDR`, `SO_BROADCAST`, `IP_TTL`/`IP_MULTICAST_TTL`, `IPV6_UNICAST_HOPS`/`IPV6_MULTICAST_HOPS`, `IP_ADD_MEMBERSHIP`/`DROP`, `IPV6_JOIN_GROUP`/`LEAVE` with close auto-leave, `MSG_PEEK`/`MSG_DONTWAIT`/`MSG_NOSIGNAL`, `tcpip_inet_pton`/`ntop`, `tcpip_getaddrinfo`/`freeaddrinfo`)
- **[stack_fuzz.c](stack_fuzz.c)** & **[run_libfuzzer.py](run_libfuzzer.py)**: Clang `libFuzzer` (50,000 runs on Linux CI) + standalone 20k mutated wire-frame fuzzer across 17 protocol seeds and all 16 modules with `-DFSA_STRICT=1 -fsanitize=address,undefined`.
- **[run_coverage.py](run_coverage.py)**: Clang `llvm-cov` coverage gate enforcing `>= 85%` total line coverage (`86.51%` measured), `>= 88%` generated C line coverage (`89.17%` measured), and `>= 90%` function coverage (`92.55%` measured).

Next: [demo](../demo/README.md).
