#!/usr/bin/env python3
"""Clang libFuzzer + SanitizerCoverage + ASan/UBSan runner for the 16-module stack."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent


def _resolve_cc(requested: str | None) -> str:
    cc = requested or os.environ.get("CC") or shutil.which("clang") or shutil.which("cc")
    if not cc:
        raise RuntimeError("No C compiler found")
    return cc


def _probe_libfuzzer(cc: str) -> tuple[bool, str]:
    probe_src = "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s){(void)d;(void)s;return 0;}\n"
    with tempfile.TemporaryDirectory(prefix="fsa-fuzz-probe-") as tmp:
        out_bin = Path(tmp) / "probe"
        proc = subprocess.run(
            [cc, "-x", "c", "-fsanitize=fuzzer", "-", "-o", str(out_bin)],
            input=probe_src,
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0 and out_bin.exists():
            return True, ""
        msg = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        return False, msg


def run_libfuzzer(out_dir: Path, runs: int, max_len: int, cc: str | None, require_libfuzzer: bool) -> int:
    out_dir = out_dir.resolve()
    if out_dir.is_relative_to(ROOT):
        raise ValueError(f"Use a fresh output directory outside {ROOT}: {out_dir}")
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    compiler = _resolve_cc(cc)
    supported, reason = _probe_libfuzzer(compiler)
    if not supported:
        summary = {
            "schema": "tcpip-stack-libfuzzer-v1",
            "status": "skipped",
            "compiler": compiler,
            "reason": reason,
        }
        (out_dir / "libfuzzer-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        if require_libfuzzer:
            raise RuntimeError(f"--require-libfuzzer set, but `{compiler} -fsanitize=fuzzer` unavailable:\n{reason}")
        print(f"SKIP: libFuzzer runtime unavailable with {compiler}; standalone wire-fuzzer covers local host")
        return 0

    build_dir = out_dir / "build"
    extra_cflags = "-g -DFSA_STRICT=1 -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer"
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "code/tools/build_stack.py"),
            "--cc", compiler,
            "--out", str(build_dir),
            "--opt=-O2",
            "--extra-cflags", extra_cflags,
        ],
        cwd=str(ROOT),
        check=True,
    )

    cflags_common = [
        "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wsign-compare", "-Wtype-limits",
        "-O2", "-g", "-DFSA_STRICT=1", "-DFSA_HOST_NO_SYS=1",
        f"-I{ROOT / 'code/include'}", f"-I{ROOT / 'code/generated/stack'}",
    ]

    # Build a small helper from stack_fuzz.c to materialize the initial seed corpus cleanly.
    seed_dumper = out_dir / "seed_dumper"
    subprocess.run(
        [
            compiler, *cflags_common, "-DFSA_FUZZ_STANDALONE",
            "-fsanitize=fuzzer-no-link,address,undefined", "-fno-omit-frame-pointer",
            str(ROOT / "tests/stack_fuzz.c"),
            str(build_dir / "libtcpip_stack_nosys.a"),
            "-o", str(seed_dumper),
        ],
        cwd=str(ROOT),
        check=True,
    )
    corpus_dir = out_dir / "corpus"
    corpus_dir.mkdir(parents=True)
    subprocess.run([str(seed_dumper), "--dump-seeds", str(corpus_dir)], check=True)

    fuzzer_bin = out_dir / "stack_libfuzzer"
    subprocess.run(
        [
            compiler, *cflags_common,
            "-fsanitize=fuzzer,address,undefined", "-fno-omit-frame-pointer",
            str(ROOT / "tests/stack_fuzz.c"),
            str(build_dir / "libtcpip_stack_nosys.a"),
            "-o", str(fuzzer_bin),
        ],
        cwd=str(ROOT),
        check=True,
    )

    env = dict(os.environ)
    env["ASAN_OPTIONS"] = "detect_leaks=0"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

    fuzz_cmd = [
        str(fuzzer_bin),
        str(corpus_dir),
        f"-runs={runs}",
        f"-max_len={max_len}",
        "-print_final_stats=1",
    ]
    proc = subprocess.run(fuzz_cmd, env=env, capture_output=True, text=True)
    combined_log = (proc.stdout or "") + (proc.stderr or "")
    (out_dir / "libfuzzer.log").write_text(combined_log, encoding="utf-8")
    if proc.returncode != 0:
        sys.stderr.write(combined_log)
        raise RuntimeError(f"libFuzzer failed with exit code {proc.returncode}")

    exec_match = re.findall(r"stat::number_of_executed_units:\s*(\d+)", combined_log)
    cov_matches = re.findall(r"\bcov:\s*(\d+)", combined_log)
    ft_matches = re.findall(r"\bft:\s*(\d+)", combined_log)
    executed_units = int(exec_match[-1]) if exec_match else runs
    final_cov = int(cov_matches[-1]) if cov_matches else None
    final_ft = int(ft_matches[-1]) if ft_matches else None

    summary = {
        "schema": "tcpip-stack-libfuzzer-v1",
        "status": "pass",
        "compiler": compiler,
        "runs": runs,
        "executed_units": executed_units,
        "final_edge_cov": final_cov,
        "final_features": final_ft,
        "seed_count": len(list(corpus_dir.glob("seed_*.bin"))),
    }
    (out_dir / "libfuzzer-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Clang libFuzzer against the 16-module generated stack.")
    parser.add_argument("--out", default="/tmp/tcpip-libfuzzer", help="Scratch build & corpus output directory.")
    parser.add_argument("--runs", type=int, default=50000, help="Number of libFuzzer executions.")
    parser.add_argument("--max-len", type=int, default=4200, help="Maximum fuzz input byte length.")
    parser.add_argument("--cc", default="clang", help="Clang compiler binary.")
    parser.add_argument("--require-libfuzzer", action="store_true", help="Fail if -fsanitize=fuzzer is unsupported.")
    args = parser.parse_args()
    return run_libfuzzer(Path(args.out), args.runs, args.max_len, args.cc, args.require_libfuzzer)


if __name__ == "__main__":
    raise SystemExit(main())
