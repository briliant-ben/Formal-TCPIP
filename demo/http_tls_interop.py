#!/usr/bin/env python3
"""Build and run dual-stack HTTP/1.1 + OpenSSL TLS 1.2/1.3 selftest & live Linux TAP curl interop."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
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


def detect_openssl_flags() -> tuple[list[str], list[str]] | None:
    if shutil.which("pkg-config"):
        pc = subprocess.run(["pkg-config", "--cflags", "--libs", "openssl"], capture_output=True, text=True)
        if pc.returncode == 0 and pc.stdout.strip():
            toks = shlex.split(pc.stdout.strip())
            cflags = [t for t in toks if t.startswith(("-I", "-D"))]
            ldflags = [t for t in toks if not t.startswith(("-I", "-D"))]
            return cflags, ldflags
    for prefix in ("/opt/homebrew/opt/openssl@3", "/usr/local/opt/openssl@3", "/opt/homebrew/opt/openssl"):
        p = Path(prefix)
        if (p / "include" / "openssl" / "ssl.h").is_file():
            return [f"-I{p / 'include'}"], [f"-L{p / 'lib'}", "-lssl", "-lcrypto"]
    if Path("/usr/include/openssl/ssl.h").is_file():
        return [], ["-lssl", "-lcrypto"]
    return None


def build_http_tls_demo(out_dir: Path) -> Path:
    flags = detect_openssl_flags()
    if flags is None:
        raise RuntimeError("OpenSSL development headers/libraries (openssl/ssl.h) not found")
    cflags_ossl, ldflags_ossl = flags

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
    demo_bin = out_dir / "stack_http_tls_demo"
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
        *cflags_ossl,
        str(ROOT / "demo/stack_http_tls_demo.c"),
        str(lib_posix),
        *ldflags_ossl,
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
    elif not shutil.which("curl"):
        reason = "`curl` command not found"
    elif os.geteuid() != 0:
        reason = f"euid={os.geteuid()} (CAP_NET_ADMIN / root required for TAP setup)"
    else:
        return None
    if require_tap:
        raise RuntimeError(f"--require-tap enabled, but TAP unavailable: {reason}")
    return reason


def run_http_tls_interop(out_dir: Path, ifname: str, duration_ms: int, require_tap: bool, use_netns: bool) -> int:
    out_dir = out_dir.resolve()
    if detect_openssl_flags() is None:
        if require_tap:
            raise RuntimeError("OpenSSL headers not found")
        print("SKIP: OpenSSL development headers not found")
        return 0

    demo_bin = build_http_tls_demo(out_dir)

    st_proc = subprocess.run([str(demo_bin), "--selftest"], capture_output=True, text=True, timeout=30.0, check=True)
    selftest = json.loads(st_proc.stdout.strip())
    if selftest.get("status") != "pass":
        raise RuntimeError(f"selftest failed: {selftest}")
    print(f"PASS: stack_http_tls_demo --selftest ({st_proc.stdout.strip()})")

    skip_reason = _check_tap_available(require_tap)
    if skip_reason is not None:
        summary = {
            "schema": "tcpip-stack-http-tls-v1",
            "status": "selftest_pass",
            "selftest": selftest,
            "tap_skipped_reason": skip_reason,
            "demo_bin": str(demo_bin),
        }
        (out_dir / "http-tls-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(f"SKIP: live TAP curl interop skipped ({skip_reason}); loopback HTTP/1.1+TLS1.2/1.3 selftest passed")
        return 0

    ready_file = out_dir / "tap.ready"
    pcap_file = out_dir / "http_tls_capture.pcap"
    for p in (ready_file, pcap_file):
        if p.exists():
            p.unlink()

    ns_name = f"fsa-httptls-{os.getpid()}" if use_netns else None
    ns_prefix = ["ip", "netns", "exec", ns_name] if ns_name else []
    ip_ns = ["ip", "-n", ns_name] if ns_name else ["ip"]

    if ns_name:
        _run(["ip", "netns", "add", ns_name], check=True)
        _run(["ip", "-n", ns_name, "link", "set", "dev", "lo", "up"], check=True)

    demo_cmd = [
        *ns_prefix,
        str(demo_bin),
        "--tap",
        "--ifname", ifname,
        "--ip", "10.78.0.2",
        "--gw", "10.78.0.1",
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
                raise RuntimeError(f"stack_http_tls_demo exited early ({proc.returncode}): {out}\n{err}")
            if time.monotonic() > deadline:
                raise RuntimeError("timed out waiting for TAP ready file")
            time.sleep(0.05)

        _run([*ip_ns, "addr", "add", "10.78.0.1/24", "dev", ifname], check=True)
        _run([*ip_ns, "-6", "addr", "add", "fd78::1/64", "dev", ifname, "nodad"], check=True)
        _run([*ip_ns, "link", "set", "dev", ifname, "up"], check=True)

        # Warm ARP/NDP before curl probes
        _run([*ns_prefix, "ping", "-c", "1", "-W", "2", "10.78.0.2"], check=True)
        _run([*ns_prefix, "ping", "-6", "-c", "1", "-W", "2", "fd78::2"], check=True)

        curl_checks = [
            ("http_v4_health", [*ns_prefix, "curl", "-fsS", "--max-time", "10", "http://10.78.0.2:8081/health"], '"modules":18'),
            ("http_v6_health", [*ns_prefix, "curl", "-6", "-fsS", "--max-time", "10", "http://[fd78::2]:8081/health"], '"modules":18'),
            ("http_v4_post_echo", [*ns_prefix, "curl", "-fsS", "--max-time", "10", "-d", "CURL-ECHO-OK", "http://10.78.0.2:8081/echo"], "CURL-ECHO-OK"),
            ("https_v4_root", [*ns_prefix, "curl", "-kfsS", "--max-time", "10", "https://10.78.0.2:8443/"], "OpenSSL TLS 1.2/1.3 OK"),
            ("https_v6_health", [*ns_prefix, "curl", "-6", "-kfsS", "--max-time", "10", "https://[fd78::2]:8443/health"], '"status":"ok"'),
            ("https_v4_tls12", [*ns_prefix, "curl", "-kfsS", "--tls-max", "1.2", "--max-time", "10", "https://10.78.0.2:8443/health"], '"modules":18'),
            ("https_v4_tls13", [*ns_prefix, "curl", "-kfsS", "--tlsv1.3", "--max-time", "10", "https://10.78.0.2:8443/health"], '"modules":18'),
        ]
        probe_results = {}
        for cname, ccmd, expect in curl_checks:
            res = _run(ccmd, check=True, timeout=15.0)
            if expect not in res.stdout:
                raise RuntimeError(f"curl check {cname} unexpected output: {res.stdout!r}")
            probe_results[cname] = True

        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=5.0)
        if proc.returncode != 0:
            raise RuntimeError(f"stack_http_tls_demo exited {proc.returncode}: {out}\n{err}")
        if not pcap_file.exists() or pcap_file.stat().st_size < 24:
            raise RuntimeError(f"missing or empty PCAP capture: {pcap_file}")

        tcpdump_frames = None
        if shutil.which("tcpdump"):
            td = _run(["tcpdump", "-nn", "-r", str(pcap_file)], check=True, timeout=10.0)
            tcpdump_frames = len([ln for ln in td.stdout.splitlines() if ln.strip()])
            if tcpdump_frames < 20:
                raise RuntimeError(f"too few captured HTTP/TLS TAP frames ({tcpdump_frames})")

        summary = {
            "schema": "tcpip-stack-http-tls-v1",
            "status": "pass",
            "netns": ns_name,
            "ifname": ifname,
            "selftest": selftest,
            "curl_checks": probe_results,
            "pcap_bytes": pcap_file.stat().st_size,
            "pcap_frames": tcpdump_frames,
        }
        (out_dir / "http-tls-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(
            f"PASS: Linux kernel TAP HTTP/1.1 + OpenSSL TLS 1.2/1.3 curl interop "
            f"(netns={ns_name or 'host'} dev={ifname}): 7/7 curl checks ok, pcap={pcap_file.stat().st_size}B frames={tcpdump_frames}"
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
    parser = argparse.ArgumentParser(description="Run dual-stack HTTP/1.1 + OpenSSL TLS 1.2/1.3 interop demo.")
    parser.add_argument("--out", default="/tmp/tcpip-http-tls", help="Scratch build & capture output directory.")
    parser.add_argument("--ifname", default="fsa1", help="Linux TAP interface name.")
    parser.add_argument("--duration-ms", type=int, default=30000, help="Maximum daemon duration in ms.")
    parser.add_argument("--require-tap", action="store_true", help="Fail instead of skipping if TAP/curl is unavailable.")
    parser.add_argument("--netns", dest="netns", action="store_true", default=True, help="Isolate TAP in an ip netns.")
    parser.add_argument("--no-netns", dest="netns", action="store_false", help="Run TAP in host namespace.")
    args = parser.parse_args()
    return run_http_tls_interop(Path(args.out), args.ifname, args.duration_ms, args.require_tap, args.netns)


if __name__ == "__main__":
    raise SystemExit(main())
