"""Run and audit pinned Lean 4.35.0 timed proofs across all 16 stack & arch IR modules."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
ALLOWED_AXIOMS = {'propext', 'Classical.choice', 'Quot.sound'}
CLAIMS = ('initial', 'timers', 'preservation', 'advance', 'dispatch')
SAFETY_CLAIMS = (
    'ModuleSafetyAudit.reachable_admitted',
    'ModuleSafetyAudit.reachable_invariants_hold',
    'ModuleSafetyAudit.reachable_state_declared',
    'ModuleSafetyAudit.reachable_timers_well_formed',
    'ModuleSafetyAudit.reachable_clock_monotone',
    'ModuleSafetyAudit.reachable_dispatch_fault_free',
    'ModuleSafetyAudit.reachable_advance_total',
)
COMPOSITION_CLAIMS = (
    'SystemCompositionCert.tcpip_bus_acyclic',
    'SystemCompositionCert.tcpip_bus_cascade_depth_bounded',
    'SystemCompositionCert.tcpip_fifo_bus_terminates',
)
AXIOM_LINE_RE = re.compile(r"^'([^']+)' depends on axioms: \[([^\]]*)\]\s*$")


def _audit_no_sorry_or_axiom(lean_src: Path) -> None:
    txt = lean_src.read_text(encoding='utf-8')
    if re.search(r'\bsorry\b', txt) or re.search(r'^\s*axiom\b', txt, re.MULTILINE):
        raise ValueError(f'Forbidden sorry/axiom token in {lean_src}')


def _parse_print_axioms(stdout: str, expected_claims: tuple[str, ...], label: str) -> dict[str, list[str]]:
    parsed: dict[str, list[str]] = {}
    for line in stdout.splitlines():
        m = AXIOM_LINE_RE.match(line.strip())
        if not m:
            continue
        claim, raw_axioms = m.group(1), m.group(2).strip()
        axs = [a.strip() for a in raw_axioms.split(',') if a.strip()]
        extra = set(axs) - ALLOWED_AXIOMS
        if extra:
            raise ValueError(f'{label} claim {claim} used non-standard axioms: {sorted(extra)}')
        parsed[claim] = axs
    for claim in expected_claims:
        if claim not in parsed:
            raise ValueError(f'{label} missing #print axioms output for {claim}')
    return parsed


def _check_one(framework: Path, lean_bin: str, out_root: Path, entry: dict):
    slug = entry['id'].replace('/', '_')
    bundle = out_root / slug
    model_path = ROOT / entry['model']
    manifest_path = ROOT / entry['manifest']
    manifest_sha = entry['proof_manifest_sha256']

    for lean_src in manifest_path.parent.glob('*.lean'):
        _audit_no_sorry_or_axiom(lean_src)

    command = [
        sys.executable, '-S', '-m', 'formal_spec_agent', 'lean-timed-check',
        str(model_path),
        '--proof-manifest', str(manifest_path),
        '--proof-sha256', manifest_sha,
        '--out', str(bundle),
        '--lean', lean_bin,
    ]
    env = dict(os.environ, PYTHONPATH=str(framework), PYTHONDONTWRITEBYTECODE='1')
    proc = subprocess.run(command, cwd=framework, env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise ValueError(
            f"{entry['id']} lean-timed-check failed (rc={proc.returncode}):\n"
            f"{proc.stdout}\n{proc.stderr}"
        )
    return entry, bundle, model_path, manifest_path, manifest_sha


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--framework', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--lean', default='lean')
    parser.add_argument('--jobs', type=int, default=min(2, os.cpu_count() or 2))
    args = parser.parse_args()

    pin = json.loads((ROOT / 'formal/stack/framework.json').read_text(encoding='utf-8'))
    framework = args.framework.resolve()
    out_root = args.out.resolve()

    try:
        head = subprocess.check_output(
            ['git', '-C', str(framework), 'rev-parse', 'HEAD'], text=True
        ).strip()
        if head != pin['commit']:
            raise ValueError(
                f"Framework HEAD {head} differs from formal/stack/framework.json ({pin['commit']})"
            )
        dirty = subprocess.check_output(
            ['git', '-C', str(framework), 'status', '--porcelain', '--untracked-files=all',
             '--', 'formal_spec_agent', 'protocol_lab'],
            text=True,
        )
        if dirty:
            raise ValueError('Use clean source files from the pinned framework commit')

        if out_root.exists():
            raise ValueError(f'Output directory already exists: {out_root}')
        out_root.mkdir(parents=True)

        lean_bin = str(Path(args.lean).resolve()) if '/' in args.lean else args.lean
        modules = pin['modules']
        if len(modules) != 16:
            raise ValueError(f'Expected 16 stack modules, got {len(modules)}')

        sys.path.insert(0, str(framework))
        from formal_spec_agent import lean_timed_check as ltc

        with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            futures = [pool.submit(_check_one, framework, lean_bin, out_root, m) for m in modules]
            results = [f.result() for f in futures]

        safety_src = ROOT / 'formal/stack/SafetyTheorems.lean'
        audit_src = ROOT / 'formal/stack/ModuleSafetyAudit.lean'
        comp_src = ROOT / 'formal/stack/SystemCompositionCert.lean'
        for extra_src in (safety_src, audit_src, comp_src):
            if not extra_src.is_file():
                raise ValueError(f'Missing Lean theorem file: {extra_src}')
            _audit_no_sorry_or_axiom(extra_src)

        comp_proc = subprocess.run(
            [sys.executable, str(ROOT / 'formal/stack/verify_system_composition.py')],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        comp_report = json.loads(comp_proc.stdout)
        if comp_report.get('status') != 'pass' or comp_report.get('lean_cert_synced') is not True:
            raise ValueError(f'System composition certificate out of sync: {comp_report}')

        first_bundle = results[0][1]
        safety_lib = out_root / 'safety_lib'
        safety_lib.mkdir(parents=True, exist_ok=True)
        safety_olean = safety_lib / 'SafetyTheorems.olean'
        compile_safety = subprocess.run(
            [lean_bin, '-o', str(safety_olean), str(safety_src)],
            env=dict(os.environ, LEAN_PATH=str(first_bundle)),
            capture_output=True,
            text=True,
            check=False,
        )
        if compile_safety.returncode != 0:
            raise ValueError(
                f'SafetyTheorems.lean failed (rc={compile_safety.returncode}):\n'
                f'{compile_safety.stdout}\n{compile_safety.stderr}'
            )

        def _audit_safety_one(entry: dict, bundle: Path) -> tuple[str, dict[str, list[str]]]:
            proc = subprocess.run(
                [lean_bin, str(audit_src)],
                env=dict(os.environ, LEAN_PATH=f'{bundle}{os.pathsep}{safety_lib}'),
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                raise ValueError(
                    f"{entry['id']} ModuleSafetyAudit failed (rc={proc.returncode}):\n"
                    f"{proc.stdout}\n{proc.stderr}"
                )
            return entry['id'], _parse_print_axioms(proc.stdout, SAFETY_CLAIMS, f"{entry['id']}/ModuleSafetyAudit")

        with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            safety_results = dict(
                f.result() for f in [pool.submit(_audit_safety_one, e, b) for e, b, _, _, _ in results]
            )

        comp_lean = subprocess.run(
            [lean_bin, str(comp_src)],
            capture_output=True,
            text=True,
            check=False,
        )
        if comp_lean.returncode != 0:
            raise ValueError(
                f'SystemCompositionCert.lean failed (rc={comp_lean.returncode}):\n'
                f'{comp_lean.stdout}\n{comp_lean.stderr}'
            )
        comp_axioms = _parse_print_axioms(comp_lean.stdout, COMPOSITION_CLAIMS, 'SystemCompositionCert')

        summary = []
        for entry, bundle, model_path, manifest_path, manifest_sha in results:
            report = ltc.inspect(bundle, model_path, manifest_path, manifest_sha, require_pass=True)
            if report.get('status') != 'checked_timed_dispatch_contract':
                raise ValueError(f"{entry['id']}: unexpected status {report.get('status')}")
            axioms = report.get('axioms', {})
            for claim in CLAIMS:
                used = set(axioms.get(claim, ()))
                extra = used - ALLOWED_AXIOMS
                if extra:
                    raise ValueError(f"{entry['id']} claim {claim} used non-standard axioms: {sorted(extra)}")
            safety_axs = safety_results[entry['id']]
            summary.append({
                'id': entry['id'],
                'status': report['status'],
                'raw_firings': report['raw_firings'],
                'conflict_groups': report['conflict_groups'],
                'axioms': axioms,
                'safety_axioms': safety_axs,
            })
            print(
                f"[OK] {entry['id']}: {report['status']} "
                f"(firings={report['raw_firings']}, conflicts={report['conflict_groups']}, "
                f"safety_theorems={len(safety_axs)}/{len(SAFETY_CLAIMS)})"
            )

        comp_summary = {
            'status': 'pass',
            'system_json_sha256': comp_report['system_json_sha256'],
            'dag_nodes': comp_report['dag_nodes'],
            'dag_edges': comp_report['dag_edges'],
            'max_path_length': comp_report['max_path_length'],
            'max_fanout': comp_report['max_fanout'],
            'axioms': comp_axioms,
        }
        print(
            f"[OK] system_composition: acyclic & FIFO bus termination verified in Lean "
            f"(nodes={comp_report['dag_nodes']}, edges={comp_report['dag_edges']}, "
            f"max_rank={comp_report['max_path_length']}, max_fanout={comp_report['max_fanout']})"
        )

        (out_root / 'stack-formal-summary.json').write_text(
            json.dumps(
                {
                    'schema': 'tcpip-stack-formal-summary-v1',
                    'commit': head,
                    'modules': summary,
                    'composition_cert': comp_summary,
                },
                indent=2,
            ) + '\n',
            encoding='utf-8',
        )
        return 0
    except Exception as error:
        print(str(error), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
