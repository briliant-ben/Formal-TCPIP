#!/usr/bin/env python3
"""Run IR-to-C99 Translation Validation (M1-M3d: 13/18 modules + M4 system composition) against Formal-TCPIP artifacts."""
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
BOUNDS_CERT_PATH = ROOT / 'code/profiles/bounds-cert.json'
FORMAL_FW_PATH = ROOT / 'formal/stack/framework.json'
INCLUDE_DIRS = [ROOT / 'code/generated/stack', ROOT / 'code/include']
SUPPORTED_MODULES = (
    'frame_pool', 'sys_port', 'stack_actor', 'udp_endpoint', 'arp_neighbor',
    'sntp_client', 'igmpv2_host', 'mldv2_host', 'ndp_neighbor', 'autoip_client',
    'dns_resolver', 'ipv4_reass', 'ipv6_reass',
)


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
    bounds_cert: Path | None = None,
    formal_framework: Path | None = None,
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
    if bounds_cert is not None:
        cmd.extend(['--bounds-cert', str(bounds_cert)])
    if formal_framework is not None:
        cmd.extend(['--formal-framework', str(formal_framework)])
    if base_oleans is not None:
        cmd.extend(['--base-oleans', str(base_oleans)])
    env = dict(__import__('os').environ, PYTHONPATH=str(framework))
    return subprocess.run(cmd, cwd=framework, env=env, capture_output=True, text=True, check=False)


def _alpha_rename_module(src: str, prefix: str) -> str:
    def _ren(m: re.Match[str]) -> str:
        return re.sub(r'(?<!->)(?<!\.)\brt\b', 'rt_alpha', m.group(0))

    pat = rf'static\s+int\s+{re.escape(prefix)}_(?:eval_guard|run_action)\s*\([^)]*\)\s*\{{.*?\n\}}'
    out = re.sub(pat, _ren, src, flags=re.DOTALL)
    if out == src:
        raise RuntimeError(f'Alpha-rename did not modify {prefix}.c')
    return out


def _run_module(module: str, framework: Path, lean_bin: str, clang_bin: str, out_dir: Path, base_oleans: Path | None = None) -> int:
    if module not in SUPPORTED_MODULES:
        raise SystemExit(f'Unsupported TV module: {module} (supported: {", ".join(SUPPORTED_MODULES)})')
    manifest = json.loads(MANIFEST_PATH.read_text(encoding='utf-8'))
    entry = manifest['modules'][module]
    model = ROOT / 'model' / entry['model']
    c_name = f'{entry["prefix"]}.c'
    c_path = ROOT / 'code/generated/stack' / c_name
    exp_m = entry['model_sha256']
    exp_c = manifest['outputs'][c_name]
    bounds_cert = None if module in ('frame_pool', 'udp_endpoint') else BOUNDS_CERT_PATH
    formal_fw = None if module in ('frame_pool', 'udp_endpoint') else FORMAL_FW_PATH
    if out_dir.exists():
        shutil.rmtree(out_dir)
    proc = _invoke_tv_check(
        framework=framework,
        model=model,
        c_source=c_path,
        expected_model_sha=exp_m,
        expected_c_sha=exp_c,
        module_id=entry['model'].removesuffix('.json'),
        lean_bin=lean_bin,
        clang_bin=clang_bin,
        out_dir=out_dir,
        bounds_cert=bounds_cert,
        formal_framework=formal_fw,
        base_oleans=base_oleans,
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
    fp_h = ROOT / 'code/generated/stack' / f'{fp["prefix"]}.h'
    fp_m_sha = fp['model_sha256']
    fp_orig = fp_c.read_text(encoding='utf-8')

    sp = manifest['modules']['sys_port']
    sp_model = ROOT / 'model' / sp['model']
    sp_c = ROOT / 'code/generated/stack' / f'{sp["prefix"]}.c'
    sp_h = ROOT / 'code/generated/stack' / f'{sp["prefix"]}.h'
    sp_m_sha = sp['model_sha256']
    sp_c_sha = manifest['outputs'][f'{sp["prefix"]}.c']
    sp_orig = sp_c.read_text(encoding='utf-8')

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

        def _stage_c(case_dir: Path, header_src: Path, c_name: str, content: str) -> Path:
            case_dir.mkdir(parents=True)
            shutil.copy2(header_src, case_dir / header_src.name)
            p = case_dir / c_name
            p.write_text(content, encoding='utf-8')
            return p

        # --- M1: frame_pool ---
        p_hash = _invoke_tv_check(
            framework=framework, model=fp_model, c_source=fp_c,
            expected_model_sha=fp_m_sha, expected_c_sha='0' * 64,
            module_id='arch/frame_pool', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'neg_fp_integrity_sha', base_oleans=base_oleans,
        )
        _record('fp_integrity_sha_mismatch', True, p_hash, 'SHA-256 mismatch')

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
            mut_c = _stage_c(tmp / name, fp_h, 'fsa_frame_pool.c', mut)
            p_mut = _invoke_tv_check(
                framework=framework, model=fp_model, c_source=mut_c,
                expected_model_sha=fp_m_sha, expected_c_sha=_sha256(mut_c),
                module_id=f'arch/frame_pool_{name}', lean_bin=lean_bin, clang_bin=clang_bin,
                out_dir=out_dir / f'neg_{name}', base_oleans=base_oleans,
                extra_include_dirs=[mut_c.parent],
            )
            _record(name, True, p_mut, 'Lean check failed')

        fp_alpha_c = _stage_c(tmp / 'fp_alpha', fp_h, 'fsa_frame_pool.c', _alpha_rename_module(fp_orig, 'fsa_frame_pool'))
        p_fp_alpha = _invoke_tv_check(
            framework=framework, model=fp_model, c_source=fp_alpha_c,
            expected_model_sha=fp_m_sha, expected_c_sha=_sha256(fp_alpha_c),
            module_id='arch/frame_pool_alpha', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'pos_fp_alpha', base_oleans=base_oleans,
            extra_include_dirs=[fp_alpha_c.parent],
        )
        _record('fp_alpha_rename_equiv', False, p_fp_alpha, 'lean_proved')

        # --- M2: sys_port ---
        # (a) Stale bounds-cert commit pin (rejected before Lean)
        stale_cert = json.loads(BOUNDS_CERT_PATH.read_text(encoding='utf-8'))
        stale_cert['formal_framework_commit'] = '0' * 40
        stale_cert_p = tmp / 'bounds-cert-stale.json'
        stale_cert_p.write_text(json.dumps(stale_cert, indent=2) + '\n', encoding='utf-8')
        p_stale = _invoke_tv_check(
            framework=framework, model=sp_model, c_source=sp_c,
            expected_model_sha=sp_m_sha, expected_c_sha=sp_c_sha,
            module_id='arch/sys_port', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'neg_sp_stale_cert',
            bounds_cert=stale_cert_p, formal_framework=FORMAL_FW_PATH,
            base_oleans=base_oleans,
        )
        _record('sp_stale_bounds_cert_commit', True, p_stale, 'commit')

        # (b) Forged tighter bounds-cert range (`sem_live` [0, 255] instead of [0, 256]) -> rejected by Lean
        tight_cert = json.loads(BOUNDS_CERT_PATH.read_text(encoding='utf-8'))
        tight_cert['modules']['sys_port']['int_bounds']['sem_live']['hi'] = 255
        tight_cert_p = tmp / 'bounds-cert-tight.json'
        tight_cert_p.write_text(json.dumps(tight_cert, indent=2) + '\n', encoding='utf-8')
        p_tight = _invoke_tv_check(
            framework=framework, model=sp_model, c_source=sp_c,
            expected_model_sha=sp_m_sha, expected_c_sha=sp_c_sha,
            module_id='arch/sys_port', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'neg_sp_forged_tight_range',
            bounds_cert=tight_cert_p, formal_framework=FORMAL_FW_PATH,
            base_oleans=base_oleans,
        )
        _record('sp_forged_tighter_range', True, p_tight, 'Lean check failed')

        # (c) Swapped fsa_rt_add_cert -> fsa_rt_sub_cert (refreshed C hash, frozen IR/cert)
        sp_swap = sp_orig.replace(
            'fsa_rt_add_cert(rt, m->v[0], INT64_C(1))',
            'fsa_rt_sub_cert(rt, m->v[0], INT64_C(1))',
            1,
        )
        if sp_swap == sp_orig:
            raise RuntimeError('Mutation sp_swapped_cert_op did not alter fsa_sys_port.c')
        sp_swap_c = _stage_c(tmp / 'sp_swap', sp_h, 'fsa_sys_port.c', sp_swap)
        p_swap = _invoke_tv_check(
            framework=framework, model=sp_model, c_source=sp_swap_c,
            expected_model_sha=sp_m_sha, expected_c_sha=_sha256(sp_swap_c),
            module_id='arch/sys_port_swap', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'neg_sp_swapped_cert_op',
            bounds_cert=BOUNDS_CERT_PATH, formal_framework=FORMAL_FW_PATH,
            base_oleans=base_oleans, extra_include_dirs=[sp_swap_c.parent],
        )
        _record('sp_swapped_cert_op', True, p_swap, 'Lean check failed')

        # (d) Corrupted rule_to_state (`1U` -> `2U` on START rule)
        sp_rts = re.sub(
            r'(fsa_sys_port_rule_to_state\[\]\s*=\s*\{\s*)1U',
            r'\g<1>2U',
            sp_orig,
            count=1,
        )
        if sp_rts == sp_orig:
            raise RuntimeError('Mutation sp_corrupted_rule_to_state did not alter fsa_sys_port.c')
        sp_rts_c = _stage_c(tmp / 'sp_rts', sp_h, 'fsa_sys_port.c', sp_rts)
        p_rts = _invoke_tv_check(
            framework=framework, model=sp_model, c_source=sp_rts_c,
            expected_model_sha=sp_m_sha, expected_c_sha=_sha256(sp_rts_c),
            module_id='arch/sys_port_rts', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'neg_sp_corrupted_rule_to_state',
            bounds_cert=BOUNDS_CERT_PATH, formal_framework=FORMAL_FW_PATH,
            base_oleans=base_oleans, extra_include_dirs=[sp_rts_c.parent],
        )
        _record('sp_corrupted_rule_to_state', True, p_rts, 'Lean check failed')

        # (e) Alpha-rename positive equivalence for sys_port (all 27 theorems & 6 cert sites)
        sp_alpha_c = _stage_c(tmp / 'sp_alpha', sp_h, 'fsa_sys_port.c', _alpha_rename_module(sp_orig, 'fsa_sys_port'))
        p_sp_alpha = _invoke_tv_check(
            framework=framework, model=sp_model, c_source=sp_alpha_c,
            expected_model_sha=sp_m_sha, expected_c_sha=_sha256(sp_alpha_c),
            module_id='arch/sys_port_alpha', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'pos_sp_alpha',
            bounds_cert=BOUNDS_CERT_PATH, formal_framework=FORMAL_FW_PATH,
            base_oleans=base_oleans, extra_include_dirs=[sp_alpha_c.parent],
        )
        _record('sp_alpha_rename_equiv', False, p_sp_alpha, 'lean_proved')

        # --- M3a: stack_actor ---
        sa_entry = manifest['modules']['stack_actor']
        sa_model = ROOT / 'model' / sa_entry['model']
        sa_c = ROOT / 'code/generated/stack/fsa_stack_actor.c'
        sa_h = ROOT / 'code/generated/stack/fsa_stack_actor.h'
        sa_m_sha = sa_entry['model_sha256']
        sa_orig = sa_c.read_text(encoding='utf-8')

        # (a) Overlapping bucket guard in {r6, r7} (q_depth == 0 -> q_depth >= 0)
        sa_ovlp = sa_orig.replace(
            'case 3: return ((m->v[0] == INT64_C(0))) != 0;',
            'case 3: return ((m->v[0] >= INT64_C(0))) != 0;',
            1,
        )
        if sa_ovlp == sa_orig:
            raise RuntimeError('Mutation sa_overlap_bucket_guard did not alter fsa_stack_actor.c')
        sa_ovlp_c = _stage_c(tmp / 'sa_ovlp', sa_h, 'fsa_stack_actor.c', sa_ovlp)
        p_sa_ovlp = _invoke_tv_check(
            framework=framework, model=sa_model, c_source=sa_ovlp_c,
            expected_model_sha=sa_m_sha, expected_c_sha=_sha256(sa_ovlp_c),
            module_id='arch/stack_actor_ovlp', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'neg_sa_overlap_bucket_guard',
            bounds_cert=BOUNDS_CERT_PATH, formal_framework=FORMAL_FW_PATH,
            base_oleans=base_oleans, extra_include_dirs=[sa_ovlp_c.parent],
        )
        _record('sa_overlap_bucket_guard', True, p_sa_ovlp, 'Lean check failed')

        # (b) Swapped fsa_rt_add_cert -> fsa_rt_sub_cert (refreshed C hash, frozen IR/cert)
        sa_swap = sa_orig.replace(
            'fsa_rt_add_cert(rt, m->v[0], INT64_C(1))',
            'fsa_rt_sub_cert(rt, m->v[0], INT64_C(1))',
            1,
        )
        if sa_swap == sa_orig:
            raise RuntimeError('Mutation sa_swapped_cert_op did not alter fsa_stack_actor.c')
        sa_swap_c = _stage_c(tmp / 'sa_swap', sa_h, 'fsa_stack_actor.c', sa_swap)
        p_sa_swap = _invoke_tv_check(
            framework=framework, model=sa_model, c_source=sa_swap_c,
            expected_model_sha=sa_m_sha, expected_c_sha=_sha256(sa_swap_c),
            module_id='arch/stack_actor_swap', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'neg_sa_swapped_cert_op',
            bounds_cert=BOUNDS_CERT_PATH, formal_framework=FORMAL_FW_PATH,
            base_oleans=base_oleans, extra_include_dirs=[sa_swap_c.parent],
        )
        _record('sa_swapped_cert_op', True, p_sa_swap, 'Lean check failed')

        # (c) Alpha-rename positive equivalence for stack_actor
        sa_alpha_c = _stage_c(tmp / 'sa_alpha', sa_h, 'fsa_stack_actor.c', _alpha_rename_module(sa_orig, 'fsa_stack_actor'))
        p_sa_alpha = _invoke_tv_check(
            framework=framework, model=sa_model, c_source=sa_alpha_c,
            expected_model_sha=sa_m_sha, expected_c_sha=_sha256(sa_alpha_c),
            module_id='arch/stack_actor_alpha', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'pos_sa_alpha',
            bounds_cert=BOUNDS_CERT_PATH, formal_framework=FORMAL_FW_PATH,
            base_oleans=base_oleans, extra_include_dirs=[sa_alpha_c.parent],
        )
        _record('sa_alpha_rename_equiv', False, p_sa_alpha, 'lean_proved')

        # --- M3b: udp_endpoint (bytes, emits, commit-before-emit) ---
        udp_entry = manifest['modules']['udp_endpoint']
        udp_model = ROOT / 'model' / udp_entry['model']
        udp_c = ROOT / 'code/generated/stack/fsa_udp.c'
        udp_h = ROOT / 'code/generated/stack/fsa_udp.h'
        udp_m_sha = udp_entry['model_sha256']
        udp_orig = udp_c.read_text(encoding='utf-8')
        udp_h_orig = udp_h.read_text(encoding='utf-8')

        def _stage_udp(case_dir: Path, c_content: str, h_content: str | None = None) -> Path:
            case_dir.mkdir(parents=True)
            (case_dir / 'fsa_udp.h').write_text(udp_h_orig if h_content is None else h_content, encoding='utf-8')
            cp = case_dir / 'fsa_udp.c'
            cp.write_text(c_content, encoding='utf-8')
            return cp

        # (a) Slice offset off-by-one
        u_slice = udp_orig.replace(
            'fsa_rt_slice(rt, ev[1].bytes, INT64_C(0), INT64_C(16))',
            'fsa_rt_slice(rt, ev[1].bytes, INT64_C(1), INT64_C(16))',
            1,
        )
        if u_slice == udp_orig:
            raise RuntimeError('Mutation udp_slice_offset_plus1 did not alter fsa_udp.c')
        u_slice_c = _stage_udp(tmp / 'udp_slice', u_slice)
        p_u_slice = _invoke_tv_check(
            framework=framework, model=udp_model, c_source=u_slice_c,
            expected_model_sha=udp_m_sha, expected_c_sha=_sha256(u_slice_c),
            module_id='stack/udp_endpoint_slice', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'neg_udp_slice_offset_plus1',
            base_oleans=base_oleans, extra_include_dirs=[u_slice_c.parent],
        )
        _record('udp_slice_offset_plus1', True, p_u_slice, 'Lean check failed')

        # (b) pack16 endian swap inside fsa_udp_etmpl_0
        u_end, n_end = re.subn(
            r'(\(\(\(uint64_t\)\(m->v\[0\]\)\)\s*>>\s*)8(\)\s*&\s*UINT64_C\(0xFF\))',
            r'\g<1>0\2',
            udp_orig,
            count=1,
        )
        if n_end != 1:
            raise RuntimeError('Mutation udp_pack16_endian_swap did not alter fsa_udp.c')
        u_end_c = _stage_udp(tmp / 'udp_endian', u_end)
        p_u_end = _invoke_tv_check(
            framework=framework, model=udp_model, c_source=u_end_c,
            expected_model_sha=udp_m_sha, expected_c_sha=_sha256(u_end_c),
            module_id='stack/udp_endpoint_endian', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'neg_udp_pack16_endian_swap',
            base_oleans=base_oleans, extra_include_dirs=[u_end_c.parent],
        )
        _record('udp_pack16_endian_swap', True, p_u_end, 'Lean check failed')

        # (c) Byte-var capacity off-by-one (16 -> 15)
        u_cap_h = udp_h_orig.replace('#define FSA_UDP_BVAR_LOCAL_IP_CAP 16U', '#define FSA_UDP_BVAR_LOCAL_IP_CAP 15U', 1)
        if u_cap_h == udp_h_orig:
            raise RuntimeError('Mutation udp_bvar_cap_16_to_15 did not alter fsa_udp.h')
        u_cap_c = _stage_udp(tmp / 'udp_cap', udp_orig, u_cap_h)
        p_u_cap = _invoke_tv_check(
            framework=framework, model=udp_model, c_source=u_cap_c,
            expected_model_sha=udp_m_sha, expected_c_sha=_sha256(u_cap_c),
            module_id='stack/udp_endpoint_cap', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'neg_udp_bvar_cap_16_to_15',
            base_oleans=base_oleans, extra_include_dirs=[u_cap_c.parent],
        )
        _record('udp_bvar_cap_16_to_15', True, p_u_cap, 'Lean check failed')

        # (d) Commit-before-emit violation: move flush_emits before error check inside run_action
        ra_m = re.search(r'(static\s+int\s+fsa_udp_run_action\s*\([^)]*\)\s*\{.*?\n\})', udp_orig, flags=re.DOTALL)
        if ra_m is None:
            raise RuntimeError('Could not locate fsa_udp_run_action')
        ra_body = ra_m.group(1)
        fl_m = re.search(r'(if\s*\(\*rt->err\)\s*return\s*0;.*?)(fsa_udp_flush_emits\([^;]+;\s*)', ra_body, flags=re.DOTALL)
        if fl_m is None:
            raise RuntimeError('Mutation udp_premature_flush_emits did not match run_action')
        u_cbe_body = ra_body[:fl_m.start(1)] + fl_m.group(2) + fl_m.group(1) + ra_body[fl_m.end(2):]
        u_cbe = udp_orig[:ra_m.start(1)] + u_cbe_body + udp_orig[ra_m.end(1):]
        u_cbe_c = _stage_udp(tmp / 'udp_cbe', u_cbe)
        p_u_cbe = _invoke_tv_check(
            framework=framework, model=udp_model, c_source=u_cbe_c,
            expected_model_sha=udp_m_sha, expected_c_sha=_sha256(u_cbe_c),
            module_id='stack/udp_endpoint_cbe', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'neg_udp_premature_flush_emits',
            base_oleans=base_oleans, extra_include_dirs=[u_cbe_c.parent],
        )
        _record('udp_premature_flush_emits', True, p_u_cbe)

        # (e) Dropped emit call (push_msg_1)
        u_drop = udp_orig.replace('fsa_udp_push_msg_1(ec, _ef0, _ef1, _ef2, _ef3);', '/* dropped emit */', 1)
        if u_drop == udp_orig:
            raise RuntimeError('Mutation udp_dropped_push_msg did not alter fsa_udp.c')
        u_drop_c = _stage_udp(tmp / 'udp_drop', u_drop)
        p_u_drop = _invoke_tv_check(
            framework=framework, model=udp_model, c_source=u_drop_c,
            expected_model_sha=udp_m_sha, expected_c_sha=_sha256(u_drop_c),
            module_id='stack/udp_endpoint_drop', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'neg_udp_dropped_push_msg',
            base_oleans=base_oleans, extra_include_dirs=[u_drop_c.parent],
        )
        _record('udp_dropped_push_msg', True, p_u_drop)

        # (f) Alpha-rename positive equivalence for udp_endpoint (including etmpl_0)
        def _ren_rt(m: re.Match[str]) -> str:
            return re.sub(r'(?<!->)(?<!\.)\brt\b', 'rt_alpha', m.group(0))

        u_alpha = re.sub(
            r'static\s+int\s+fsa_udp_(?:eval_guard|run_action)\s*\([^)]*\)\s*\{.*?\n\}',
            _ren_rt,
            udp_orig,
            flags=re.DOTALL,
        )
        if u_alpha == udp_orig:
            raise RuntimeError('Alpha-rename did not alter fsa_udp.c')
        u_alpha_c = _stage_udp(tmp / 'udp_alpha', u_alpha)
        p_u_alpha = _invoke_tv_check(
            framework=framework, model=udp_model, c_source=u_alpha_c,
            expected_model_sha=udp_m_sha, expected_c_sha=_sha256(u_alpha_c),
            module_id='stack/udp_endpoint_alpha', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'pos_udp_alpha',
            base_oleans=base_oleans, extra_include_dirs=[u_alpha_c.parent],
        )
        _record('udp_alpha_rename_equiv', False, p_u_alpha, 'lean_proved')


        # --- M3c: arp_neighbor (timers, tie-break, cancel, cert op) ---
        arp_entry = manifest['modules']['arp_neighbor']
        arp_model = ROOT / 'model' / arp_entry['model']
        arp_c = ROOT / 'code/generated/stack/fsa_arp.c'
        arp_h = ROOT / 'code/generated/stack/fsa_arp.h'
        arp_m_sha = arp_entry['model_sha256']
        arp_orig = arp_c.read_text(encoding='utf-8')
        arp_h_orig = arp_h.read_text(encoding='utf-8')

        def _stage_arp(case_dir: Path, c_content: str) -> Path:
            case_dir.mkdir(parents=True)
            (case_dir / 'fsa_arp.h').write_text(arp_h_orig, encoding='utf-8')
            cp = case_dir / 'fsa_arp.c'
            cp.write_text(c_content, encoding='utf-8')
            return cp

        arp_mutations = {
            'arp_due_gt_to_ge': (
                'if (next < 0 || m->due[next] > at_ms)',
                'if (next < 0 || m->due[next] >= at_ms)',
            ),
            'arp_tiebreak_lt_to_gt': (
                'strcmp(fsa_arp_timer_names[i], fsa_arp_timer_names[next]) < 0',
                'strcmp(fsa_arp_timer_names[i], fsa_arp_timer_names[next]) > 0',
            ),
            'arp_drop_expiring_cancel': (
                'if (expiring >= 0) m->active[expiring] = 0U;',
                '/* dropped expiring cancel */',
            ),
            'arp_add_cert_to_sub_cert': (
                'm->v[0] = fsa_rt_add_cert(rt, m->v[0], INT64_C(1));',
                'm->v[0] = fsa_rt_sub_cert(rt, m->v[0], INT64_C(1));',
            ),
        }
        for name, (old_s, new_s) in arp_mutations.items():
            mut = arp_orig.replace(old_s, new_s, 1)
            if mut == arp_orig:
                raise RuntimeError(f'Mutation {name} did not alter fsa_arp.c')
            mut_c = _stage_arp(tmp / name, mut)
            p_mut = _invoke_tv_check(
                framework=framework, model=arp_model, c_source=mut_c,
                expected_model_sha=arp_m_sha, expected_c_sha=_sha256(mut_c),
                module_id=f'stack/arp_neighbor_{name}', lean_bin=lean_bin, clang_bin=clang_bin,
                out_dir=out_dir / f'neg_{name}',
                bounds_cert=BOUNDS_CERT_PATH, formal_framework=FORMAL_FW_PATH,
                base_oleans=base_oleans, extra_include_dirs=[mut_c.parent],
            )
            _record(name, True, p_mut)

        arp_alpha = re.sub(
            r'static\s+int\s+fsa_arp_(?:eval_guard|run_action)\s*\([^)]*\)\s*\{.*?\n\}',
            _ren_rt,
            arp_orig,
            flags=re.DOTALL,
        )
        if arp_alpha == arp_orig:
            raise RuntimeError('Alpha-rename did not alter fsa_arp.c')
        arp_alpha_c = _stage_arp(tmp / 'arp_alpha', arp_alpha)
        p_arp_alpha = _invoke_tv_check(
            framework=framework, model=arp_model, c_source=arp_alpha_c,
            expected_model_sha=arp_m_sha, expected_c_sha=_sha256(arp_alpha_c),
            module_id='stack/arp_neighbor_alpha', lean_bin=lean_bin, clang_bin=clang_bin,
            out_dir=out_dir / 'pos_arp_alpha',
            bounds_cert=BOUNDS_CERT_PATH, formal_framework=FORMAL_FW_PATH,
            base_oleans=base_oleans, extra_include_dirs=[arp_alpha_c.parent],
        )
        _record('arp_alpha_rename_equiv', False, p_arp_alpha, 'lean_proved')

    all_ok = all(r['ok'] for r in results)
    summary = {'schema': 'tcpip-tv-negative-v1', 'status': 'pass' if all_ok else 'fail', 'cases': results}
    (out_dir / 'tv-negative-report.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary, indent=2))
    return 0 if all_ok else 1



def _run_system(framework: Path, lean_bin: str, clang_bin: str, out_dir: Path) -> int:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    manifest = json.loads(MANIFEST_PATH.read_text(encoding='utf-8'))
    recipe_p = ROOT / 'model/tcpip-stack-system.json'
    sys_c = ROOT / 'code/generated/stack/tcpip_stack.c'
    sys_h = ROOT / 'code/generated/stack/tcpip_stack.h'
    cert_lean = ROOT / 'formal/stack/SystemCompositionCert.lean'
    inv_json = ROOT / 'code/tv/coverage-inventory.json'
    exp_r = manifest['recipe_sha256']
    exp_c = manifest['outputs']['tcpip_stack.c']
    sys_orig = sys_c.read_text(encoding='utf-8')

    def _inv(c_path: Path, exp_c_sha: str, od: Path, extra_inc: list[Path] | None = None) -> subprocess.CompletedProcess[str]:
        cmd = [
            sys.executable, '-m', 'formal_spec_agent', 'tv-system-check',
            '--recipe', str(recipe_p),
            '--c-source', str(c_path),
            '--composition-cert', str(cert_lean),
            '--coverage-inventory', str(inv_json),
            '--expected-recipe-sha256', exp_r,
            '--expected-c-sha256', exp_c_sha,
            '--lean', lean_bin,
            '--clang', clang_bin,
            '--out', str(od),
        ]
        for d in [*(extra_inc or []), *INCLUDE_DIRS]:
            cmd.extend(['--include-dir', str(d)])
        env = dict(__import__('os').environ, PYTHONPATH=str(framework))
        return subprocess.run(cmd, cwd=framework, env=env, capture_output=True, text=True, check=False)

    p_pos = _inv(sys_c, exp_c, out_dir / 'positive')
    if p_pos.returncode != 0:
        sys.stdout.write(p_pos.stdout)
        sys.stderr.write(p_pos.stderr)
        return p_pos.returncode

    cases: list[dict[str, object]] = [{
        'case': 'tcpip_stack_positive',
        'ok': True,
        'returncode': p_pos.returncode,
        'expected_reject': False,
    }]
    with tempfile.TemporaryDirectory(prefix='tcpip-tv-sys-mut-') as td:
        tmp = Path(td)
        def _stage(name: str, txt: str) -> Path:
            d = tmp / name
            d.mkdir(parents=True)
            shutil.copy2(sys_h, d / sys_h.name)
            p = d / sys_c.name
            p.write_text(txt, encoding='utf-8')
            return p

        # 5 negative mutations
        muts = {
            'sys_delete_route_edge': (
                '{ 1U, (uint16_t)TCPIP_STACK_MOD_IPV6_ICMPV6, (uint16_t)FSA_IP6_EV_NET_RX_V6, 1U },',
                '{ 255U, 0U, 0U, 0U },',
            ),
            'sys_swap_dest_event': (
                '{ 0U, (uint16_t)TCPIP_STACK_OUT_UDP_RX, 0U, 0U },',
                '{ 0U, (uint16_t)TCPIP_STACK_OUT_WIRE_TX, 0U, 0U },',
            ),
            'sys_mutate_rargs_proj': (
                'fsa_val_t rargs[2] = { it->fields[0], it->fields[4] };',
                'fsa_val_t rargs[2] = { it->fields[4], it->fields[0] };',
            ),
            'sys_corrupt_fifo_wrap': (
                'sys->bus_tail = (uint16_t)((sys->bus_tail + 1U) % (uint16_t)TCPIP_STACK_BUS_QUEUE_CAP);',
                'sys->bus_tail = (uint16_t)(sys->bus_tail + 1U);',
            ),
            'sys_bypass_direct_out_guard': (
                'if (sys->bus_count == 0U && tcpip_stack_try_direct_output(',
                'if (1 && tcpip_stack_try_direct_output(',
            ),
        }
        for name, (old_s, new_s) in muts.items():
            mtxt = sys_orig.replace(old_s, new_s, 1)
            if mtxt == sys_orig:
                raise RuntimeError(f'Mutation {name} did not alter tcpip_stack.c')
            mp = _stage(name, mtxt)
            pm = _inv(mp, _sha256(mp), out_dir / f'neg_{name}', [mp.parent])
            cases.append({'case': name, 'ok': pm.returncode != 0, 'returncode': pm.returncode, 'expected_reject': True})

        # Alpha rename in drain_bus
        atxt = re.sub(
            r'static\s+void\s+tcpip_stack_drain_bus\s*\([^)]*\)\s*\{.*?\n\}',
            lambda m: re.sub(r'\bit\b', 'it_alpha', m.group(0)),
            sys_orig,
            flags=re.DOTALL,
        )
        if atxt == sys_orig:
            raise RuntimeError('Alpha rename did not alter tcpip_stack.c')
        ap = _stage('alpha', atxt)
        pa = _inv(ap, _sha256(ap), out_dir / 'pos_alpha', [ap.parent])
        cases.append({'case': 'sys_alpha_rename_equiv', 'ok': pa.returncode == 0, 'returncode': pa.returncode, 'expected_reject': False})

    all_ok = all(c['ok'] for c in cases)
    summary = {'schema': 'tcpip-tv-system-suite-v1', 'status': 'pass' if all_ok else 'fail', 'cases': cases}
    (out_dir / 'tv-system-suite-report.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary, indent=2))
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--framework', type=Path, required=True)
    parser.add_argument('--lean', default='lean')
    parser.add_argument('--clang', default='clang')
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--base-oleans', type=Path, default=None)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--module', default=None)
    group.add_argument('--negative', action='store_true')
    group.add_argument('--system', action='store_true')
    group.add_argument('--precompile-base', action='store_true')
    args = parser.parse_args()
    fw = args.framework.resolve()
    out = args.out.resolve()
    if args.precompile_base:
        _precompile_base(fw, args.lean, out)
        print(f'Precompiled base Lean oleans into {out}')
        return 0
    if args.negative:
        return _run_negative(fw, args.lean, args.clang, out)
    if args.system:
        return _run_system(fw, args.lean, args.clang, out)
    base_oleans = args.base_oleans.resolve() if args.base_oleans is not None else None
    return _run_module(args.module, fw, args.lean, args.clang, out, base_oleans=base_oleans)


if __name__ == '__main__':
    raise SystemExit(main())
