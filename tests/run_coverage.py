#!/usr/bin/env python3
"""Clang llvm-cov coverage gate (>= 85% total, >= 88% generated C, >= 90% functions)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent


def _load_nfr_cov_thresholds() -> tuple[float, float, float]:
    nfr_path = ROOT / "code/profiles/standard.nfr.json"
    if nfr_path.is_file():
        cov = json.loads(nfr_path.read_text(encoding="utf-8")).get("empirical_gates", {}).get("coverage", {})
        return (
            float(cov.get("min_line_cov", 85.0)),
            float(cov.get("min_gen_line_cov", 88.0)),
            float(cov.get("min_fn_cov", 90.0)),
        )
    return 85.0, 88.0, 90.0


def _find_llvm_tool(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    if sys.platform == "darwin" and shutil.which("xcrun"):
        proc = subprocess.run(["xcrun", "--find", name], capture_output=True, text=True)
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    raise RuntimeError(f"Required LLVM coverage tool `{name}` not found")


def _resolve_cc(requested: str | None) -> str:
    cc = requested or os.environ.get("CC") or shutil.which("clang") or shutil.which("cc")
    if not cc:
        raise RuntimeError("No C compiler found")
    return cc


def run_coverage(
    out_dir: Path,
    cc: str | None,
    min_line_cov: float,
    min_gen_line_cov: float,
    min_fn_cov: float,
    fuzz_iters: int,
) -> int:
    out_dir = out_dir.resolve()
    if out_dir.is_relative_to(ROOT):
        raise ValueError(f"Use a fresh output directory outside {ROOT}: {out_dir}")
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    compiler = _resolve_cc(cc)
    llvm_profdata = _find_llvm_tool("llvm-profdata")
    llvm_cov = _find_llvm_tool("llvm-cov")

    build_dir = out_dir / "build"
    cov_cflags = "-fprofile-instr-generate -fcoverage-mapping"
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "code/tools/build_stack.py"),
            "--cc", compiler,
            "--out", str(build_dir),
            "--opt=-O1",
            "--extra-cflags", cov_cflags,
        ],
        cwd=str(ROOT),
        check=True,
    )

    cflags_common = [
        "-std=c99", "-Wall", "-Wextra", "-Werror", "-Wsign-compare", "-Wtype-limits",
        "-O1", "-fprofile-instr-generate", "-fcoverage-mapping",
        f"-I{ROOT / 'code/include'}", f"-I{ROOT / 'code/generated/stack'}",
    ]

    suite_nosys = out_dir / "suite_nosys_cov"
    suite_posix = out_dir / "suite_posix_cov"
    fuzz_bin = out_dir / "stack_fuzz_cov"

    subprocess.run(
        [
            compiler, *cflags_common, "-DFSA_HOST_NO_SYS=1",
            str(ROOT / "tests/stack_suite.c"),
            str(build_dir / "libtcpip_stack_nosys.a"),
            "-o", str(suite_nosys),
        ],
        cwd=str(ROOT),
        check=True,
    )
    subprocess.run(
        [
            compiler, *cflags_common, "-DFSA_HOST_NO_SYS=0", "-pthread",
            str(ROOT / "tests/stack_suite.c"),
            str(build_dir / "libtcpip_stack_posix.a"),
            "-o", str(suite_posix),
        ],
        cwd=str(ROOT),
        check=True,
    )
    subprocess.run(
        [
            compiler, *cflags_common, "-DFSA_FUZZ_STANDALONE", "-DFSA_HOST_NO_SYS=1",
            str(ROOT / "tests/stack_fuzz.c"),
            str(build_dir / "libtcpip_stack_nosys.a"),
            "-o", str(fuzz_bin),
        ],
        cwd=str(ROOT),
        check=True,
    )

    raw_profiles = [
        (suite_nosys, [], out_dir / "suite_nosys.profraw"),
        (suite_posix, [], out_dir / "suite_posix.profraw"),
        (fuzz_bin, ["--iters", str(fuzz_iters)], out_dir / "stack_fuzz.profraw"),
    ]
    for bin_path, args, profraw in raw_profiles:
        env = dict(os.environ)
        env["LLVM_PROFILE_FILE"] = str(profraw)
        subprocess.run([str(bin_path), *args], env=env, check=True)

    merged = out_dir / "merged.profdata"
    subprocess.run(
        [llvm_profdata, "merge", "-sparse", *[str(p[2]) for p in raw_profiles], "-o", str(merged)],
        check=True,
    )

    cov_targets = [
        str(ROOT / "code/generated/stack"),
        str(ROOT / "code/src/host_runtime.c"),
        str(ROOT / "code/src/tcpip_sock.c"),
        str(ROOT / "code/src/tcpip_mdns.c"),
        str(ROOT / "code/ports/posix/tcpip_os_port_posix.c"),
    ]
    obj_flags = [
        str(suite_posix),
        "-object", str(suite_nosys),
        "-object", str(fuzz_bin),
        f"-instr-profile={merged}",
    ]

    report_proc = subprocess.run(
        [llvm_cov, "report", *obj_flags, *cov_targets],
        capture_output=True, text=True, check=True,
    )
    (out_dir / "coverage-report.txt").write_text(report_proc.stdout, encoding="utf-8")

    export_proc = subprocess.run(
        [llvm_cov, "export", "--summary-only", *obj_flags, *cov_targets],
        capture_output=True, text=True, check=True,
    )
    exported = json.loads(export_proc.stdout)
    totals = exported["data"][0]["totals"]
    files = exported["data"][0]["files"]

    gen_lines_count = 0
    gen_lines_covered = 0
    gen_prefix = str((ROOT / "code/generated/stack").resolve()) + os.sep
    for entry in files:
        fname = str(Path(entry["filename"]).resolve())
        if fname.startswith(gen_prefix) and fname.endswith(".c"):
            ln = entry["summary"]["lines"]
            gen_lines_count += ln["count"]
            gen_lines_covered += ln["covered"]

    total_line_cov = float(totals["lines"]["percent"])
    total_fn_cov = float(totals["functions"]["percent"])
    total_region_cov = float(totals["regions"]["percent"])
    gen_line_cov = (100.0 * gen_lines_covered / gen_lines_count) if gen_lines_count else 0.0

    summary = {
        "schema": "tcpip-stack-coverage-v1",
        "status": "pass",
        "compiler": compiler,
        "total_line_percent": round(total_line_cov, 2),
        "generated_c_line_percent": round(gen_line_cov, 2),
        "total_function_percent": round(total_fn_cov, 2),
        "total_region_percent": round(total_region_cov, 2),
        "thresholds": {
            "min_line_cov": min_line_cov,
            "min_gen_line_cov": min_gen_line_cov,
            "min_fn_cov": min_fn_cov,
        },
        "lines_covered": totals["lines"]["covered"],
        "lines_total": totals["lines"]["count"],
        "generated_lines_covered": gen_lines_covered,
        "generated_lines_total": gen_lines_count,
    }

    failures: list[str] = []
    if total_line_cov < min_line_cov:
        failures.append(f"total line coverage {total_line_cov:.2f}% < {min_line_cov:.2f}%")
    if gen_line_cov < min_gen_line_cov:
        failures.append(f"generated C line coverage {gen_line_cov:.2f}% < {min_gen_line_cov:.2f}%")
    if total_fn_cov < min_fn_cov:
        failures.append(f"total function coverage {total_fn_cov:.2f}% < {min_fn_cov:.2f}%")
    if failures:
        summary["status"] = "fail"
        summary["failures"] = failures

    (out_dir / "coverage-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(report_proc.stdout)
    print(json.dumps(summary))
    if failures:
        raise RuntimeError("Coverage gate failed: " + "; ".join(failures))
    return 0


def main() -> int:
    default_line_cov, default_gen_cov, default_fn_cov = _load_nfr_cov_thresholds()
    parser = argparse.ArgumentParser(description="Enforce llvm-cov code coverage thresholds on Formal-TCPIP.")
    parser.add_argument("--out", default="/tmp/tcpip-cov", help="Scratch build & profile output directory.")
    parser.add_argument("--cc", default="clang", help="Clang compiler binary.")
    parser.add_argument("--min-line-cov", type=float, default=default_line_cov, help="Minimum total line coverage %%.")
    parser.add_argument("--min-gen-line-cov", type=float, default=default_gen_cov, help="Minimum generated C line coverage %%.")
    parser.add_argument("--min-fn-cov", type=float, default=default_fn_cov, help="Minimum total function coverage %%.")
    parser.add_argument("--fuzz-iters", type=int, default=2000, help="Standalone fuzzer iterations under profile.")
    args = parser.parse_args()
    return run_coverage(
        Path(args.out), args.cc,
        args.min_line_cov, args.min_gen_line_cov, args.min_fn_cov,
        args.fuzz_iters,
    )


if __name__ == "__main__":
    raise SystemExit(main())
