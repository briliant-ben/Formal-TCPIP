#!/usr/bin/env python3
"""Linux kernel <-> verified C99 stack interop check over a real /dev/net/tun TAP device."""

from __future__ import annotations

import argparse
import hashlib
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
            [sys.executable, str(ROOT / "code/build_stack.py"), "--out", str(lib_dir)],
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
        f"-I{ROOT / 'code'}",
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
                raise RuntimeError(f"UDP echo mismatch on probe {i}: got {echoed!r}, expected {msg!r}")


def _test_tcp_echo(target_ip: str, port: int = 8080, total_bytes: int = 65536) -> None:
    payload = bytes((i * 31 + 7) & 0xFF for i in range(total_bytes))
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
        deadline = time.monotonic() + 12.0
        while len(received) < total_bytes and time.monotonic() < deadline:
            chunk = sock.recv(8192)
            if not chunk:
                break
            received.extend(chunk)
        t.join(timeout=5.0)
        if send_err:
            raise RuntimeError(f"TCP sender error: {send_err[0]}")
    if len(received) != total_bytes:
        raise RuntimeError(f"TCP echo short read: got {len(received)} bytes, expected {total_bytes}")
    got_sha = hashlib.sha256(received).hexdigest()
    if got_sha != expected_sha:
        raise RuntimeError(f"TCP echo digest mismatch: got {got_sha}, expected {expected_sha}")


def run_tap_interop(out_dir: Path, ifname: str, duration_ms: int, require_tap: bool) -> int:
    demo_bin = build_tap_demo(out_dir)
    skip_reason = _check_tap_available(require_tap)
    if skip_reason is not None:
        print(f"SKIP: TAP interop skipped ({skip_reason}); compiled {demo_bin}")
        return 0

    ready_file = out_dir / "tap.ready"
    pcap_file = out_dir / "tap_capture.pcap"
    for p in (ready_file, pcap_file):
        if p.exists():
            p.unlink()

    proc = subprocess.Popen(
        [
            str(demo_bin),
            "--ifname",
            ifname,
            "--ip",
            "10.77.0.2",
            "--gw",
            "10.77.0.1",
            "--duration-ms",
            str(duration_ms),
            "--pcap",
            str(pcap_file),
            "--ready-file",
            str(ready_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 5.0
        while not ready_file.exists():
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=2.0)
                raise RuntimeError(f"stack_tap_demo exited early ({proc.returncode}): {out}\n{err}")
            if time.monotonic() > deadline:
                raise RuntimeError("timed out waiting for TAP ready file")
            time.sleep(0.05)

        _run(["ip", "addr", "add", "10.77.0.1/24", "dev", ifname])
        _run(["ip", "-6", "addr", "add", "fd77::1/64", "dev", ifname, "nodad"])
        _run(["ip", "link", "set", "dev", ifname, "up"])

        ping_cmd = ["ping", "-c", "3", "-W", "2", "10.77.0.2"]
        ping_res = _run(ping_cmd, check=True, timeout=10.0)
        _test_udp_echo("10.77.0.2", 7007)
        _test_tcp_echo("10.77.0.2", 8080, 65536)

        _run(["ping", "-6", "-c", "3", "-W", "2", "fd77::2"], check=True, timeout=10.0)
        _test_udp_echo("fd77::2", 7007)
        _test_tcp_echo("fd77::2", 8080, 65536)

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
            if tcpdump_frames < 10:
                raise RuntimeError(f"too few captured TAP frames ({tcpdump_frames})")

        print(
            f"PASS: Linux kernel TAP dual-stack interop on {ifname}: "
            f"ICMPv4/v6 ping ok, UDPv4/v6 4x echo ok, TCPv4/v6 64 KiB stream echo ok, "
            f"pcap={pcap_file.stat().st_size}B frames={tcpdump_frames}"
        )
        _ = ping_res
        return 0
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
        _run(["ip", "link", "set", "dev", ifname, "down"], check=False)
        _run(["ip", "link", "del", "dev", ifname], check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Linux kernel TAP interop against TCPIP-Model.")
    parser.add_argument("--out", default="/tmp/tcpip-tap", help="Scratch build & capture output directory.")
    parser.add_argument("--ifname", default="fsa0", help="Linux TAP interface name.")
    parser.add_argument("--duration-ms", type=int, default=15000, help="Maximum daemon duration in ms.")
    parser.add_argument("--require-tap", action="store_true", help="Fail instead of skipping if TAP is unavailable.")
    args = parser.parse_args()
    return run_tap_interop(Path(args.out), args.ifname, args.duration_ms, args.require_tap)


if __name__ == "__main__":
    raise SystemExit(main())
