#!/usr/bin/env python3
"""Cross-compile TCPIP_PROFILE_TINY for ARM Cortex-M3 (-Os), verify <=64 KiB SRAM, and run QEMU."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

TINY_GENERATED_SOURCES = [
    "code/generated/stack/fsa_sys_port.c",
    "code/generated/stack/fsa_frame_pool.c",
    "code/generated/stack/fsa_stack_actor.c",
    "code/generated/stack/fsa_eth_ip.c",
    "code/generated/stack/fsa_arp.c",
    "code/generated/stack/fsa_udp.c",
    "code/generated/stack/fsa_tcp.c",
    "code/generated/stack/tcpip_stack.c",
]

def _load_cm3_budget(key: str, fallback: int) -> int:
    nfr_path = ROOT / "code/profiles/cortex-m3.nfr.json"
    if nfr_path.is_file():
        gates = json.loads(nfr_path.read_text(encoding="utf-8")).get("empirical_gates", {})
        if key in gates:
            return int(gates[key])
    return fallback


MAX_CM3_TEXT_BYTES = _load_cm3_budget("max_elf_text_bytes", 75 * 1024)
MAX_CM3_RAM_BYTES = _load_cm3_budget("max_elf_ram_bytes", 64 * 1024)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build & run Cortex-M3 Tiny profile self-test under QEMU.")
    parser.add_argument("--out", default="/tmp/tcpip-cm3", help="Scratch build directory outside repo.")
    parser.add_argument("--require-qemu", action="store_true", help="Fail instead of skipping if ARM tools missing.")
    args = parser.parse_args()

    gcc = shutil.which("arm-none-eabi-gcc")
    size_bin = shutil.which("arm-none-eabi-size")
    qemu = shutil.which("qemu-system-arm")
    missing = [name for name, path in (("arm-none-eabi-gcc", gcc), ("arm-none-eabi-size", size_bin), ("qemu-system-arm", qemu)) if not path]
    if missing:
        msg = f"Cortex-M3 toolchain/QEMU missing: {', '.join(missing)}"
        if args.require_qemu:
            print(f"ERROR: {msg}", file=sys.stderr)
            return 1
        print(f"SKIP: {msg}")
        return 0

    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    elf = out_dir / "cortex_m_selftest.elf"

    sources = [str(ROOT / s) for s in TINY_GENERATED_SOURCES] + [
        str(ROOT / "demo/cortex_m/startup_cm3.c"),
        str(ROOT / "demo/cortex_m/cortex_m_selftest.c"),
    ]
    cmd = [
        gcc,
        "-mcpu=cortex-m3",
        "-mthumb",
        "-Os",
        "-flto",
        "-std=c99",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wsign-compare",
        "-Wtype-limits",
        "-ffunction-sections",
        "-fdata-sections",
        "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables",
        "-fmerge-all-constants",
        "-DFSA_HOST_NO_SYS=1",
        "-DTCPIP_PROFILE_TINY",
        f"-I{ROOT / 'code/include'}",
        f"-I{ROOT / 'code/generated/stack'}",
        *sources,
        "-nostartfiles",
        "--specs=nano.specs",
        "--specs=nosys.specs",
        "-Wl,--gc-sections",
        "-T",
        str(ROOT / "demo/cortex_m/mps2_an385.ld"),
        "-o",
        str(elf),
    ]
    subprocess.run(cmd, check=True)

    sz_out = subprocess.check_output([size_bin, str(elf)], text=True)
    m = re.search(r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+", sz_out, re.MULTILINE)
    if not m:
        raise RuntimeError(f"Failed to parse arm-none-eabi-size output:\n{sz_out}")
    text_bytes = int(m.group(1))
    data_bytes = int(m.group(2))
    bss_bytes = int(m.group(3))
    ram_bytes = data_bytes + bss_bytes
    if text_bytes > MAX_CM3_TEXT_BYTES:
        raise RuntimeError(f"Cortex-M3 .text {text_bytes} B exceeds {MAX_CM3_TEXT_BYTES} B")
    if ram_bytes > MAX_CM3_RAM_BYTES:
        raise RuntimeError(f"Cortex-M3 SRAM (.data+.bss) {ram_bytes} B exceeds {MAX_CM3_RAM_BYTES} B")

    qres = subprocess.run(
        [
            qemu,
            "-M",
            "mps2-an385",
            "-nographic",
            "-semihosting-config",
            "enable=on,target=native",
            "-kernel",
            str(elf),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if qres.returncode != 0:
        raise RuntimeError(
            f"QEMU exited {qres.returncode}:\nstdout:\n{qres.stdout}\nstderr:\n{qres.stderr}"
        )
    if "PASS: cortex_m3 bare-metal selftest ok" not in qres.stdout:
        raise RuntimeError(f"QEMU output missing expected PASS marker:\n{qres.stdout}\n{qres.stderr}")

    print(
        json.dumps(
            {
                "schema": "tcpip-cortex-m3-v1",
                "status": "pass",
                "board": "mps2-an385",
                "text_bytes": text_bytes,
                "max_text_bytes": MAX_CM3_TEXT_BYTES,
                "data_bytes": data_bytes,
                "bss_bytes": bss_bytes,
                "ram_bytes": ram_bytes,
                "max_ram_bytes": MAX_CM3_RAM_BYTES,
                "qemu_stdout": qres.stdout.strip(),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
