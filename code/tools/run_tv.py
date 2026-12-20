#!/usr/bin/env python3
"""Run IR-to-C99 Translation Validation (M1: `frame_pool`) against delivered Formal-TCPIP artifacts."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / 'code/generated/stack/manifest.json'
INCLUDE_DIRS = [ROOT / 'code/generated/stack', ROOT / 'code/include']


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _precompile_base(framework: Path, lean_bin: str, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    code = (
        'import shutil, subprocess, os\n'
        'from pathlib import Path\n'
        'from formal_spec_agent.lean_timed_check import MODULES as BASE\n'
        'from formal_spec_agent.tv_check import LEAN_DIR, TV_MODULES\n'
        f'out = Path({str(out_dir)!r})\n'
        'for mod in (*BASE, *TV_MODULES):\n'
        '    shutil.copy2(LEAN_DIR / f"{mod}.lean", out / f"{mod}.lean")\n'
        'env = dict(os.environ, LEAN_PATH=str(out))\n'
        'for mod in (*BASE, *TV_MODULES):\n'
        f'    p = subprocess.run([{lean_bin!r}, "-o", f"{{mod}}.olean", f"{{mod}}.lean"], cwd=out, env=env, capture_output=True, text=True)\n'
        '    if p.returncode != 0:\n'
        '        raise SystemExit(f"Failed {mod}.lean:\\n{p.stdout}\\n{p.stderr}")\n'
    )
    env = dict(__import__('os').environ, PYTHONPATH=str(framework))
    proc = subprocess.run([sys.executable, '-c', code], env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f'Base Lean precompile failed:\n{proc.stdout}\n{proc.stderr}')


def _invoke_tv_check(
    *,
    framework: Path,
    model: Path,
    c_source: Path,
    expected_model_sha: str,
    expected_c_sha: str,
    module_id: str,
    lean_bin: str,
    clang_bin: str,
    out_dir: Path,
    base_oleans: Path | None = None,
    extra_include_dirs: list[Path] | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = [
        sys.executable, '-m', 'formal_spec_agent', 'tv-check',
        '--model', str(model),
        '--c-source', str(c_source),
        '--module-id', module_id,
        '--config-mode', 'both',
        '--expected-model-sha256', expected_model_sha,
        '--expected-c-sha256', expected_c_sha,
        '--lean', lean_bin,
        '--clang', clang_bin,
        '--out', str(out_dir),
    ]
    for d in [*(extra_include_dirs or []), *INCLUDE_DIRS]:
        cmd.extend(['--include-dir', str(d)])
    if base_oleans is not None:
        cmd.extend(['--base-oleans', str(base_oleans)])
    env = dict(__import__('os').environ, PYTHONPATH=str(framework))
    return subprocess.run(cmd, cwd=framework, env=env, capture_output=True, text=True, check=False)


def _alpha_rename_fp(src: str) -> str:
    def _ren(m: re.Match[str]) -> str:
        return re.sub(r'\brt\b', 'rt_alpha', m.group(0))

    out = re.sub(
        r'static\s+int\s+fsa_frame_pool_(?:eval_guard|run_action)\s*\([^)]*\)\s*\{.*?\n\}',
        _ren,
        src,
        flags=re.DOTALL,
    )
    if out == src:
        raise RuntimeError('Alpha-rename did not modify fsa_frame_pool.c')
    return out


def _run_module(module: str, framework: Path, lean_bin: str, clang_bin: str, out_dir: Path) -> int:
    if module != 'frame_pool':
        raise SystemExit(f'Unsupported M1 TV module: {module} (supported: frame_pool)')
    manifest = json.loads(MANIFEST_PATH.read_text(encoding='utf-8'))
    entry = manifest['modules'][module]
    model = ROOT / 'model' / entry['model']
    c_name = f'{entry["prefix"]}.c'
    c_path = ROOT / 'code/generated/stack' / c_name
    exp_m = entry['model_sha256']
    exp_c = manifest['outputs'][c_name]
    if out_dir.exists():
        shutil.rmtree(out_dir)
    proc = _invoke_tv_check(
        framework=framework,
        model=model,
        c_source=c_path,
        expected_model_sha=exp_m,
        expected_c_sha=exp_c,
        module_id=f'arch/{module}',
        lean_bin=lean_bin,
        clang_bin=clang_bin,
        out_dir=out_dir,
    )
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    return proc.returncode


def _run_negative(framework: Path, lean_bin: str, clang_bin: str, out_dir: Path) -> int:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    manifest = json.loads(MANIFEST_PATH.read_text(encoding='utf-8'))
    fp = manifest['modules']['frame_pool']
    fp_model = ROOT / 'model' / fp['model']
    fp_c = ROOT / 'code/generated/stack' / f'{fp["prefix"]}.c'
    fp_m_sha = fp['model_sha256']
    fp_c_sha = manifest['outputs'][f'{fp["prefix"]}.c']
    fp_orig = fp_c.read_text(encoding='utf-8')

    results: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix='tcpip-tv-neg-') as td:
        tmp = Path(td)
        base_oleans = tmp / 'base_oleans'
        _precompile_base(framework, lean_bin, base_oleans)

        def _record(name: str, expected_rc_nonzero: bool, proc: subprocess.CompletedProcess[str], expect_substr: str = '') -> None:
            combined = (proc.stdout + '\n' + proc.stderr).strip()
            ok = (proc.returncode != 0) if expected_rc_nonzero else (proc.returncode == 0)
            if expect_substr and expect_substr not in combined:
                ok = False
            results.append({
                'case': name,
                'ok': ok,
                'returncode': proc.returncode,
                'expected_reject': expected_rc_nonzero,
                'snippet': combined[:280],
            })

        # 1. Integrity hash mismatch (must fail before Lean)
        p_hash = _invoke_tv_check(
            framework=framework, model=fp_model, c_source=fp_c,
            expected_model_sha=fp_m_sha, expected_c_sha='0' * 64,
            module_id='arch/frame_pool', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'neg_integrity_sha', base_oleans=base_oleans,
        )
        _record('fp_integrity_sha_mismatch', True, p_hash, 'SHA-256 mismatch')

        # 2. Four semantic mutations (frozen IR/goals, refreshed mutated C hash)
        fp_mutations = {
            'fp_guard_gt_to_ge': lambda s: s.replace('!(m->v[0] <= INT64_C(0))', '!(m->v[0] < INT64_C(0))', 1),
            'fp_swapped_slots': lambda s: s.replace(
                'm->v[0] = fsa_rt_sub(rt, m->v[0], INT64_C(1));\n            m->v[1] = fsa_rt_add(rt, m->v[1], INT64_C(1));',
                'm->v[1] = fsa_rt_sub(rt, m->v[1], INT64_C(1));\n            m->v[0] = fsa_rt_add(rt, m->v[0], INT64_C(1));',
                1,
            ),
            'fp_corrupted_se_bkt': lambda s: re.sub(
                r'(fsa_frame_pool_se_bkt\[1\]\[3\]\s*=\s*\{\s*\{\s*)0(\s*,\s*)1',
                r'\g<1>1\g<2>0',
                s,
                count=1,
            ),
            'fp_reset_const_127': lambda s: s.replace('m->v[0] = INT64_C(128);', 'm->v[0] = INT64_C(127);', 1),
        }
        for name, fn in fp_mutations.items():
            mut = fn(fp_orig)
            if mut == fp_orig:
                raise RuntimeError(f'Mutation {name} did not alter fsa_frame_pool.c')
            mut_dir = tmp / name
            mut_dir.mkdir(parents=True)
            shutil.copy2(ROOT / 'code/generated/stack/fsa_frame_pool.h', mut_dir / 'fsa_frame_pool.h')
            mut_c = mut_dir / 'fsa_frame_pool.c'
            mut_c.write_text(mut, encoding='utf-8')
            p_mut = _invoke_tv_check(
                framework=framework, model=fp_model, c_source=mut_c,
                expected_model_sha=fp_m_sha, expected_c_sha=_sha256(mut_c),
                module_id=f'arch/frame_pool_{name}', lean_bin=lean_bin, clang_bin=clang_bin,
                out_dir=out_dir / f'neg_{name}', base_oleans=base_oleans,
                extra_include_dirs=[mut_dir],
            )
            _record(name, True, p_mut, 'Lean check failed')

        # 3. Alpha-rename positive equivalence
        alpha_dir = tmp / 'fp_alpha'
        alpha_dir.mkdir(parents=True)
        shutil.copy2(ROOT / 'code/generated/stack/fsa_frame_pool.h', alpha_dir / 'fsa_frame_pool.h')
        ren_c = alpha_dir / 'fsa_frame_pool.c'
        ren_c.write_text(_alpha_rename_fp(fp_orig), encoding='utf-8')
        p_alpha = _invoke_tv_check(
            framework=framework, model=fp_model, c_source=ren_c,
            expected_model_sha=fp_m_sha, expected_c_sha=_sha256(ren_c),
            module_id='arch/frame_pool_alpha', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'pos_fp_alpha', base_oleans=base_oleans,
            extra_include_dirs=[alpha_dir],
        )
        _record('fp_alpha_rename_equiv', False, p_alpha, 'lean_proved')

    all_ok = all(r['ok'] for r in results)
    summary = {'schema': 'tcpip-tv-negative-v1', 'status': 'pass' if all_ok else 'fail', 'cases': results}
    (out_dir / 'tv-negative-report.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary, indent=2))
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--framework', type=Path, required=True)
    parser.add_argument('--lean', default='lean')
    parser.add_argument('--clang', default='clang')
    parser.add_argument('--out', type=Path, required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--module', default=None)
    group.add_argument('--negative', action='store_true')
    args = parser.parse_args()
    fw = args.framework.resolve()
    out = args.out.resolve()
    if args.negative:
        return _run_negative(fw, args.lean, args.clang, out)
    return _run_module(args.module, fw, args.lean, args.clang, out)


if __name__ == '__main__':
    raise SystemExit(main())
