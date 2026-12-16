"""Verify Formal-TCPIP Target NFR specs (`fsa-nfr-v1`) and Lean bounds certificate."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PROFILES = ('standard', 'tiny', 'cortex-m3')
NFR_REQUIRED_SECTIONS = ('params', 'codegen_controls', 'static_contracts', 'empirical_gates')


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_standalone(profiles: tuple[str, ...] = DEFAULT_PROFILES) -> dict:
    """Validate NFR profile schemas, Lean bounds certificate digests, and generated manifest links."""
    code_pin = json.loads((ROOT / 'code/stack_framework.json').read_text(encoding='utf-8'))
    formal_pin = json.loads((ROOT / 'formal/stack/framework.json').read_text(encoding='utf-8'))
    if code_pin['commit'] != formal_pin['commit']:
        raise ValueError(
            f"Framework commit mismatch: code/stack_framework.json={code_pin['commit']} "
            f"!= formal/stack/framework.json={formal_pin['commit']}"
        )

    cert_path = ROOT / 'code/profiles/bounds-cert.json'
    if not cert_path.is_file():
        raise ValueError(f'Missing Lean bounds certificate: {cert_path}')
    cert = json.loads(cert_path.read_text(encoding='utf-8'))
    if cert.get('schema') != 'fsa-lean-bounds-cert-v1':
        raise ValueError(f"Unexpected bounds-cert schema: {cert.get('schema')}")
    if cert.get('formal_framework_commit') != formal_pin['commit']:
        raise ValueError(
            f"bounds-cert formal_framework_commit {cert.get('formal_framework_commit')} "
            f"!= pinned {formal_pin['commit']}"
        )

    recipe_path = ROOT / 'model/tcpip-stack-system.json'
    if cert.get('recipe_sha256') != _sha256(recipe_path):
        raise ValueError('bounds-cert recipe_sha256 mismatch with model/tcpip-stack-system.json')

    cert_mods = cert.get('modules', {})
    if len(cert_mods) != len(formal_pin['modules']):
        raise ValueError(
            f"bounds-cert covers {len(cert_mods)} modules, expected {len(formal_pin['modules'])}"
        )
    for fmod in formal_pin['modules']:
        mod_id = fmod['id'].split('/')[-1]
        if mod_id not in cert_mods:
            raise ValueError(f'bounds-cert missing module {mod_id}')
        centry = cert_mods[mod_id]
        if centry.get('proof_manifest_sha256') != fmod['proof_manifest_sha256']:
            raise ValueError(f'bounds-cert proof_manifest_sha256 mismatch for {mod_id}')
        if centry.get('model_sha256') != _sha256(ROOT / fmod['model']):
            raise ValueError(f'bounds-cert model_sha256 mismatch for {mod_id}')
        if _sha256(ROOT / fmod['manifest']) != fmod['proof_manifest_sha256']:
            raise ValueError(f'formal proof manifest digest mismatch for {mod_id}')

    cert_sha = _sha256(cert_path)
    gen_manifest_path = ROOT / 'code/generated/stack/manifest.json'
    gen_manifest = json.loads(gen_manifest_path.read_text(encoding='utf-8'))
    if gen_manifest.get('bounds_cert_sha256') != cert_sha:
        raise ValueError(
            f"code/generated/stack/manifest.json bounds_cert_sha256 "
            f"{gen_manifest.get('bounds_cert_sha256')} != {cert_sha}"
        )
    elided_total = int(gen_manifest.get('proof_elided_ops_total', 0))
    if elided_total <= 0:
        raise ValueError(f'Expected proof_elided_ops_total > 0 in generated manifest, got {elided_total}')

    profile_summaries = {}
    for pname in profiles:
        ppath = ROOT / f'code/profiles/{pname}.nfr.json'
        if not ppath.is_file():
            raise ValueError(f'Missing NFR profile: {ppath}')
        pdata = json.loads(ppath.read_text(encoding='utf-8'))
        if pdata.get('schema') != 'fsa-nfr-v1':
            raise ValueError(f'{ppath} has unexpected schema: {pdata.get("schema")}')
        if pdata.get('profile') != pname:
            raise ValueError(f'{ppath} profile={pdata.get("profile")!r} != {pname!r}')
        for sec in NFR_REQUIRED_SECTIONS:
            if not isinstance(pdata.get(sec), dict):
                raise ValueError(f'{ppath} missing dict section {sec!r}')
        profile_summaries[pname] = {
            'target': pdata.get('target'),
            'empirical_gates': pdata['empirical_gates'],
        }

    return {
        'schema': 'tcpip-nfr-check-v1',
        'status': 'pass',
        'mode': 'standalone',
        'framework_commit': formal_pin['commit'],
        'bounds_cert_sha256': cert_sha,
        'proof_elided_ops_total': elided_total,
        'profiles': profile_summaries,
    }


def check_nfr(
    framework: Path | None = None,
    python: Path | None = None,
    profiles: tuple[str, ...] = DEFAULT_PROFILES,
) -> dict:
    """Run standalone validation, and Stage 1+2 formal `nfr-check` when `--framework` is provided."""
    result = verify_standalone(profiles=profiles)
    if framework is None:
        return result

    framework = framework.resolve()
    py_bin = str(python or sys.executable)
    env = dict(os.environ, PYTHONPATH=str(framework), PYTHONDONTWRITEBYTECODE='1')
    recipe = str(ROOT / 'model/tcpip-stack-system.json')
    formal_fw = str(ROOT / 'formal/stack/framework.json')
    cert_path = str(ROOT / 'code/profiles/bounds-cert.json')

    vproc = subprocess.run(
        [
            py_bin, '-S', '-m', 'formal_spec_agent', 'bounds-cert',
            recipe, '--formal-framework', formal_fw, '--out', cert_path, '--verify',
        ],
        cwd=framework,
        env=env,
        capture_output=True,
        text=True,
    )
    if vproc.returncode != 0:
        raise ValueError(f'bounds-cert --verify failed: {vproc.stderr or vproc.stdout}')

    for pname in profiles:
        ppath = str(ROOT / f'code/profiles/{pname}.nfr.json')
        nproc = subprocess.run(
            [
                py_bin, '-S', '-m', 'formal_spec_agent', 'nfr-check', ppath,
            ],
            cwd=framework,
            env=env,
            capture_output=True,
            text=True,
        )
        if nproc.returncode != 0:
            raise ValueError(f'nfr-check failed for {pname}: {nproc.stderr or nproc.stdout}')
        result['profiles'][pname]['static_report'] = json.loads(nproc.stdout)

    result['mode'] = 'full'
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--framework', type=Path, default=None)
    parser.add_argument('--python', type=Path, default=Path(sys.executable))
    parser.add_argument('--profiles', nargs='+', default=list(DEFAULT_PROFILES))
    args = parser.parse_args()
    try:
        res = check_nfr(
            framework=args.framework,
            python=args.python,
            profiles=tuple(args.profiles),
        )
        print(json.dumps(res))
        return 0
    except (ValueError, OSError, KeyError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        print(json.dumps({'schema': 'tcpip-nfr-check-v1', 'status': 'rejected', 'reason': str(exc)}), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
