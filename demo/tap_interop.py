#!/usr/bin/env python3
"""Linux kernel <-> verified C99 stack interop check over isolated ip netns + /dev/net/tun TAP."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DUT_MAC = "02:00:00:00:77:02"


def _run(cmd: list[str], *, check: bool = True, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, check=check, timeout=timeout)


def _find_cc() -> str:
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        raise RuntimeError("no C compiler found")
    return cc


def build_tap_demo(out_dir: Path) -> Path:
    """Build libtcpip_stack_posix.a (if absent) and link demo/stack_tap_demo."""
    out_dir.mkdir(parents=True, exist_ok=True)
    lib_dir = out_dir / "build"
    lib_posix = lib_dir / "libtcpip_stack_posix.a"
    if not lib_posix.exists():
        if lib_dir.exists():
            shutil.rmtree(lib_dir)
        subprocess.run(
            [sys.executable, str(ROOT / "code/tools/build_stack.py"), "--out", str(lib_dir)],
            cwd=str(ROOT),
            check=True,
        )
    cc = _find_cc()
    demo_bin = out_dir / "stack_tap_demo"
    cmd = [
        cc,
        "-std=c99",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wsign-compare",
        "-Wtype-limits",
        "-DFSA_HOST_NO_SYS=0",
        f"-I{ROOT / 'code/include'}",
        f"-I{ROOT / 'code/generated/stack'}",
        str(ROOT / "demo/stack_tap_demo.c"),
        str(lib_posix),
        "-pthread",
        "-o",
        str(demo_bin),
    ]
    subprocess.run(cmd, check=True)
    return demo_bin


def _check_tap_available(require_tap: bool) -> str | None:
    if sys.platform != "linux":
        reason = f"platform={sys.platform} (Linux /dev/net/tun required)"
    elif not os.path.exists("/dev/net/tun"):
        reason = "/dev/net/tun not present"
    elif not shutil.which("ip"):
        reason = "iproute2 (`ip`) command not found"
    elif os.geteuid() != 0:
        reason = f"euid={os.geteuid()} (CAP_NET_ADMIN / root required for TAP setup)"
    else:
        return None
    if require_tap:
        raise RuntimeError(f"--require-tap enabled, but TAP unavailable: {reason}")
    return reason


def _test_udp_echo(target_ip: str, port: int = 7007) -> None:
    af = socket.AF_INET6 if ":" in target_ip else socket.AF_INET
    with socket.socket(af, socket.SOCK_DGRAM) as s:
        s.settimeout(1.5)
        for i in range(4):
            if i == 3:
                msg = (b"tap-udp-1200-" + (b"0123456789abcdef" * 75))[:1200]
            else:
                msg = f"tap-udp-probe-{i}-0123456789abcdef".encode("ascii")
            echoed = None
            for _attempt in range(5):
                s.sendto(msg, (target_ip, port))
                try:
                    data, _addr = s.recvfrom(2048)
                    echoed = data
                    break
                except socket.timeout:
                    continue
            if echoed != msg:
                raise RuntimeError(f"UDP echo mismatch on probe {i} ({target_ip}): got {len(echoed or b'')}B, expected {len(msg)}B")


def _test_tcp_echo(target_ip: str, port: int = 8080, total_bytes: int = 65536, seed: int = 0) -> None:
    payload = bytes(((i + seed) * 31 + 7) & 0xFF for i in range(total_bytes))
    expected_sha = hashlib.sha256(payload).hexdigest()

    received = bytearray()
    send_err: list[BaseException] = []

    with socket.create_connection((target_ip, port), timeout=10.0) as sock:
        sock.settimeout(10.0)

        def sender() -> None:
            try:
                view = memoryview(payload)
                off = 0
                while off < total_bytes:
                    chunk = view[off : off + 4096]
                    n = sock.send(chunk)
                    if n <= 0:
                        raise RuntimeError("socket.send returned 0")
                    off += n
            except BaseException as exc:  # pragma: no cover - surfaced below
                send_err.append(exc)

        t = threading.Thread(target=sender, daemon=True)
        t.start()
        deadline = time.monotonic() + 15.0
        while len(received) < total_bytes and time.monotonic() < deadline:
            chunk = sock.recv(8192)
            if not chunk:
                break
            received.extend(chunk)
        t.join(timeout=5.0)
        if send_err:
            raise RuntimeError(f"TCP sender error ({target_ip}): {send_err[0]}")
    if len(received) != total_bytes:
        raise RuntimeError(f"TCP echo short read ({target_ip}): got {len(received)} bytes, expected {total_bytes}")
    got_sha = hashlib.sha256(received).hexdigest()
    if got_sha != expected_sha:
        raise RuntimeError(f"TCP echo digest mismatch ({target_ip}): got {got_sha}, expected {expected_sha}")


def _test_concurrent_dual_stack_tcp() -> None:
    targets = [
        ("10.77.0.2", 11),
        ("10.77.0.2", 29),
        ("fd77::2", 47),
        ("fd77::2", 61),
    ]
    errors: list[BaseException] = []

    def worker(ip: str, seed: int) -> None:
        try:
            _test_tcp_echo(ip, 8080, 16384, seed=seed)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(ip, seed)) for ip, seed in targets]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20.0)
        if t.is_alive():
            errors.append(RuntimeError("concurrent TCP worker timed out"))
    if errors:
        raise RuntimeError(f"Concurrent dual-stack TCP failed: {errors[0]}")


def _run_probe_suite(ifname: str, summary_out: Path | None) -> int:
    # 1. Basic ICMPv4 + ARP echo
    _run(["ping", "-c", "3", "-W", "2", "10.77.0.2"], check=True, timeout=10.0)

    # 2. IPv4 kernel fragmentation -> verified ipv4_reass
    _run(["ip", "route", "replace", "10.77.0.2/32", "dev", ifname, "mtu", "1000"], check=True)
    try:
        _run(["ping", "-c", "2", "-M", "dont", "-s", "1200", "-W", "2", "10.77.0.2"], check=True, timeout=10.0)
    finally:
        _run(["ip", "route", "del", "10.77.0.2/32"], check=False)

    # 3. Basic ICMPv6 + NDP echo
    _run(["ping", "-6", "-c", "3", "-W", "2", "fd77::2"], check=True, timeout=10.0)

    # 4. IPv6 kernel fragmentation -> verified ipv6_reass
    _run(["ip", "-6", "route", "replace", "fd77::2/128", "dev", ifname, "mtu", "1280"], check=True)
    try:
        _run(["ping", "-6", "-c", "2", "-M", "dont", "-s", "1300", "-W", "2", "fd77::2"], check=True, timeout=10.0)
    finally:
        _run(["ip", "-6", "route", "del", "fd77::2/128"], check=False)

    # 5. Kernel neighbor table check (both ARP & NDP resolved to DUT_MAC)
    neigh = _run(["ip", "neigh", "show", "dev", ifname], check=True)
    if "10.77.0.2" not in neigh.stdout or "fd77::2" not in neigh.stdout or DUT_MAC not in neigh.stdout.lower():
        raise RuntimeError(f"Missing expected kernel neighbor entries on {ifname}:\n{neigh.stdout}")

    # 6. UDPv4 & UDPv6 echo (including 1200B payload)
    _test_udp_echo("10.77.0.2", 7007)
    _test_udp_echo("fd77::2", 7007)

    # 7. TCPv4 & TCPv6 64 KiB stream echo
    _test_tcp_echo("10.77.0.2", 8080, 65536, seed=1)
    _test_tcp_echo("fd77::2", 8080, 65536, seed=2)

    # 8. Concurrent dual-stack TCP (2x IPv4 + 2x IPv6 x 16 KiB)
    _test_concurrent_dual_stack_tcp()

    if summary_out is not None:
        probe_data = {
            "icmpv4_ping": True,
            "ipv4_kernel_frag_reasm": True,
            "icmpv6_ping": True,
            "ipv6_kernel_frag_reasm": True,
            "kernel_neigh_verified": True,
            "udpv4_and_1200b": True,
            "udpv6_and_1200b": True,
            "tcpv4_64k_sha256": True,
            "tcpv6_64k_sha256": True,
            "concurrent_4x16k_dual_stack_tcp": True,
            "neigh_table": neigh.stdout.strip().splitlines(),
        }
        summary_out.write_text(json.dumps(probe_data, indent=2) + "\n", encoding="utf-8")
    return 0


def run_tap_interop(out_dir: Path, ifname: str, duration_ms: int, require_tap: bool, use_netns: bool) -> int:
    out_dir = out_dir.resolve()
    demo_bin = build_tap_demo(out_dir)
    skip_reason = _check_tap_available(require_tap)
    if skip_reason is not None:
        summary = {
            "schema": "tcpip-stack-tap-v1",
            "status": "skipped",
            "reason": skip_reason,
            "demo_bin": str(demo_bin),
        }
        (out_dir / "tap-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(f"SKIP: TAP interop skipped ({skip_reason}); compiled {demo_bin}")
        return 0

    ready_file = out_dir / "tap.ready"
    pcap_file = out_dir / "tap_capture.pcap"
    probe_json = out_dir / "probe-results.json"
    for p in (ready_file, pcap_file, probe_json):
        if p.exists():
            p.unlink()

    ns_name = f"fsa-tap-{os.getpid()}" if use_netns else None
    ns_prefix = ["ip", "netns", "exec", ns_name] if ns_name else []
    ip_ns = ["ip", "-n", ns_name] if ns_name else ["ip"]

    if ns_name:
        _run(["ip", "netns", "add", ns_name], check=True)
        _run(["ip", "-n", ns_name, "link", "set", "dev", "lo", "up"], check=True)

    demo_cmd = [
        *ns_prefix,
        str(demo_bin),
        "--ifname", ifname,
        "--ip", "10.77.0.2",
        "--gw", "10.77.0.1",
        "--duration-ms", str(duration_ms),
        "--pcap", str(pcap_file),
        "--ready-file", str(ready_file),
    ]
    proc = subprocess.Popen(demo_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 5.0
        while not ready_file.exists():
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=2.0)
                raise RuntimeError(f"stack_tap_demo exited early ({proc.returncode}): {out}\n{err}")
            if time.monotonic() > deadline:
                raise RuntimeError("timed out waiting for TAP ready file")
            time.sleep(0.05)

        _run([*ip_ns, "addr", "add", "10.77.0.1/24", "dev", ifname], check=True)
        _run([*ip_ns, "-6", "addr", "add", "fd77::1/64", "dev", ifname, "nodad"], check=True)
        _run([*ip_ns, "link", "set", "dev", ifname, "up"], check=True)

        if ns_name:
            probe_cmd = [
                "ip", "netns", "exec", ns_name,
                sys.executable, str(Path(__file__).resolve()),
                "--run-probes",
                "--ifname", ifname,
                "--probe-summary", str(probe_json),
            ]
            subprocess.run(probe_cmd, check=True, timeout=60.0)
        else:
            _run_probe_suite(ifname, probe_json)

        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=5.0)
        if proc.returncode != 0:
            raise RuntimeError(f"stack_tap_demo exited {proc.returncode}: {out}\n{err}")
        if not pcap_file.exists() or pcap_file.stat().st_size < 24:
            raise RuntimeError(f"missing or empty PCAP capture: {pcap_file}")

        tcpdump_frames = None
        if shutil.which("tcpdump"):
            td = _run(["tcpdump", "-nn", "-r", str(pcap_file)], check=True, timeout=10.0)
            tcpdump_frames = len([ln for ln in td.stdout.splitlines() if ln.strip()])
            if tcpdump_frames < 40:
                raise RuntimeError(f"too few captured TAP frames ({tcpdump_frames})")

        probes_data = json.loads(probe_json.read_text(encoding="utf-8")) if probe_json.exists() else {}
        summary = {
            "schema": "tcpip-stack-tap-v1",
            "status": "pass",
            "netns": ns_name,
            "ifname": ifname,
            "pcap_bytes": pcap_file.stat().st_size,
            "pcap_frames": tcpdump_frames,
            "probes": probes_data,
        }
        (out_dir / "tap-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(
            f"PASS: Linux kernel TAP dual-stack interop (netns={ns_name or 'host'} dev={ifname}): "
            f"ICMPv4/v6+frag reasm ok, neigh ok, UDPv4/v6+1200B ok, TCPv4/v6 64KiB + 4x16KiB concurrent ok, "
            f"pcap={pcap_file.stat().st_size}B frames={tcpdump_frames}"
        )
        return 0
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
        _run([*ip_ns, "link", "set", "dev", ifname, "down"], check=False)
        _run([*ip_ns, "link", "del", "dev", ifname], check=False)
        if ns_name:
            _run(["ip", "netns", "del", ns_name], check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Linux kernel TAP interop against Formal-TCPIP.")
    parser.add_argument("--out", default="/tmp/tcpip-tap", help="Scratch build & capture output directory.")
    parser.add_argument("--ifname", default="fsa0", help="Linux TAP interface name.")
    parser.add_argument("--duration-ms", type=int, default=30000, help="Maximum daemon duration in ms.")
    parser.add_argument("--require-tap", action="store_true", help="Fail instead of skipping if TAP is unavailable.")
    parser.add_argument("--netns", dest="netns", action="store_true", default=True, help="Isolate TAP in an ip netns namespace.")
    parser.add_argument("--no-netns", dest="netns", action="store_false", help="Run TAP in the host network namespace.")
    parser.add_argument("--run-probes", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--probe-summary", default="", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.run_probes:
        summary_path = Path(args.probe_summary) if args.probe_summary else None
        return _run_probe_suite(args.ifname, summary_path)
    return run_tap_interop(Path(args.out), args.ifname, args.duration_ms, args.require_tap, args.netns)


if __name__ == "__main__":
    raise SystemExit(main())
