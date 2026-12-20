"""End-to-end tests for the 18-module Formal-TCPIP C99 dual-stack library."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'code/tools'))
sys.path.insert(0, str(ROOT / 'demo'))
import build_stack  # noqa: E402
import check_nfr  # noqa: E402
import package_release  # noqa: E402
import stack_demo  # noqa: E402

FORBIDDEN_LWIP_RE = re.compile(r'\b(?:pbuf|memp|pcb|lwip_[A-Za-z0-9_]*)\b', re.IGNORECASE)


class GeneratedStackTests(unittest.TestCase):
    def test_pins_manifests_and_zero_lwip_naming(self):
        visible = {p.name for p in ROOT.iterdir() if p.is_dir() and not p.name.startswith(('.', '__'))}
        self.assertEqual(visible, {'spec', 'model', 'formal', 'code', 'tests', 'demo'})

        stack_code_pin = json.loads((ROOT / 'code/stack_framework.json').read_text(encoding='utf-8'))
        stack_formal_pin = json.loads((ROOT / 'formal/stack/framework.json').read_text(encoding='utf-8'))
        self.assertEqual(stack_code_pin['commit'], stack_formal_pin['commit'])
        self.assertEqual(len(stack_formal_pin['modules']), 18)

        manifest = build_stack.verify_manifest()
        self.assertEqual(len(manifest['modules']), 18)

        scan_roots = [
            ROOT / 'spec/arch', ROOT / 'spec/stack',
            ROOT / 'model/arch', ROOT / 'model/stack', ROOT / 'model/tcpip-stack-system.json',
            ROOT / 'formal/stack',
            ROOT / 'code/generated/stack', ROOT / 'code/include',
            ROOT / 'code/src', ROOT / 'code/ports', ROOT / 'code/tools', ROOT / 'code/cmake',
            ROOT / 'code/profiles', ROOT / 'code/tv',
            ROOT / 'formal/stack/verify_system_composition.py',
            ROOT / 'tests/stack_suite.c', ROOT / 'tests/stack_fuzz.c',
            ROOT / 'demo/stack_live_driver.c', ROOT / 'demo/stack_demo.py', ROOT / 'demo/stack_bench.c',
            ROOT / 'demo/stack_tap_demo.c', ROOT / 'demo/tap_interop.py',
            ROOT / 'demo/stack_http_tls_demo.c', ROOT / 'demo/http_tls_interop.py',
            ROOT / 'demo/cortex_m', ROOT / 'demo/cortex_m_check.py',
        ]
        for entry in scan_roots:
            files = [entry] if entry.is_file() else [
                p for p in entry.rglob('*')
                if p.is_file() and p.suffix in ('.c', '.h', '.py', '.json', '.md', '.lean', '.ld')
            ]
            for fpath in files:
                txt = fpath.read_text(encoding='utf-8')
                match = FORBIDDEN_LWIP_RE.search(txt)
                self.assertIsNone(match, f'Forbidden identifier {match and match.group(0)} in {fpath}')

    def test_size_budget_freertos_and_e2e_suites(self):
        cc = os.environ.get('CC') or shutil.which('cc')
        self.assertIsNotNone(cc)
        with tempfile.TemporaryDirectory(prefix='tcpip-stack-ut-') as tmp:
            troot = Path(tmp)
            fast_build = build_stack.build_stack(
                troot / 'fast', cc=cc, opt='-Os', run_size_check=True, check_freertos=True
            )
            self.assertEqual(fast_build['status'], 'pass')
            self.assertLessEqual(fast_build['generated_text_bytes'], build_stack.MAX_GENERATED_TEXT_BYTES)
            self.assertLessEqual(fast_build['system_ram_bytes'], build_stack.MAX_SYSTEM_RAM_BYTES)

            tiny_build = build_stack.build_stack(
                troot / 'tiny', cc=cc, opt='-Os', run_size_check=True, check_freertos=True, tiny=True
            )
            self.assertEqual(tiny_build['status'], 'pass')
            self.assertLessEqual(tiny_build['generated_text_bytes'], build_stack.MAX_TINY_TEXT_BYTES)
            self.assertLessEqual(tiny_build['system_ram_bytes'], build_stack.MAX_TINY_RAM_BYTES)

            strict_build = build_stack.build_stack(
                troot / 'strict', cc=cc, opt='-Os', extra_cflags='-DFSA_STRICT=1', check_freertos=True
            )
            self.assertEqual(strict_build['status'], 'pass')

            base_flags = [
                '-std=c99', '-Wall', '-Wextra', '-Werror', '-Wsign-compare', '-Wtype-limits',
                '-O2', f'-I{ROOT / "code/include"}', f'-I{ROOT / "code/generated/stack"}',
            ]
            # 1. NO_SYS=1 suite
            nosys_bin = troot / 'suite_nosys'
            subprocess.run(
                [cc, *base_flags, '-DFSA_HOST_NO_SYS=1', str(ROOT / 'tests/stack_suite.c'),
                 fast_build['nosys_archive'], '-o', str(nosys_bin)],
                check=True,
            )
            r_nosys = subprocess.run([str(nosys_bin)], capture_output=True, text=True, timeout=60, check=True)
            self.assertIn('ALL 44 STACK SUITE TESTS PASSED (NO_SYS=1)', r_nosys.stdout)

            # 2. NO_SYS=0 multi-threaded POSIX actor suite (with -DFSA_STRICT=1 runtime checks!)
            posix_bin = troot / 'suite_posix_strict'
            subprocess.run(
                [cc, *base_flags, '-DFSA_STRICT=1', '-DFSA_HOST_NO_SYS=0', '-pthread',
                 str(ROOT / 'tests/stack_suite.c'), strict_build['posix_archive'], '-o', str(posix_bin)],
                check=True,
            )
            r_posix = subprocess.run([str(posix_bin)], capture_output=True, text=True, timeout=60, check=True)
            self.assertIn('ALL 45 STACK SUITE TESTS PASSED (NO_SYS=0)', r_posix.stdout)

            # 3. Live PCAP demo
            demo_res = stack_demo.run_demo(troot / 'demo_out')
            self.assertEqual(demo_res['status'], 'pass')
            self.assertGreaterEqual(demo_res['protocol_frame_counts']['frames'], 20)

            # 4. -O2 benchmark
            bench_lib = build_stack.build_stack(troot / 'bench_lib', cc=cc, opt='-O2')
            bench_bin = troot / 'stack_bench'
            subprocess.run(
                [cc, *base_flags, '-DFSA_HOST_NO_SYS=1', str(ROOT / 'demo/stack_bench.c'),
                 bench_lib['nosys_archive'], '-o', str(bench_bin)],
                check=True,
            )
            r_bench = subprocess.run([str(bench_bin)], capture_output=True, text=True, timeout=60, check=True)
            bench_data = json.loads(r_bench.stdout.strip())
            self.assertGreater(bench_data['tcp_bulk_8mib_mbps'], 10.0)

            # 5. Strict wire fuzzer smoke under -DFSA_STRICT=1
            fuzz_bin = troot / 'stack_fuzz'
            subprocess.run(
                [cc, *base_flags, '-DFSA_STRICT=1', '-DFSA_FUZZ_STANDALONE',
                 '-DFSA_HOST_NO_SYS=1', str(ROOT / 'tests/stack_fuzz.c'),
                 strict_build['nosys_archive'], '-o', str(fuzz_bin)],
                check=True,
            )
            r_fuzz = subprocess.run(
                [str(fuzz_bin), '--iters', '2000'],
                capture_output=True, text=True, timeout=60, check=True,
            )
            self.assertIn('PASS: stack_fuzz completed 2000 strict mutated iterations', r_fuzz.stdout)

            # 6. C++17 extern "C" header & link check (NO_SYS=1)
            cxx = shutil.which('c++') or shutil.which('g++') or shutil.which('clang++')
            if cxx:
                cpp_src = troot / 'cpp_smoke.cpp'
                cpp_bin = troot / 'cpp_smoke'
                cpp_src.write_text(
                    '#include "tcpip_config.h"\n'
                    '#include "tcpip_os_port.h"\n'
                    '#include "host_runtime.h"\n'
                    '#include "tcpip_sock.h"\n'
                    '#include "tcpip_mdns.h"\n'
                    'int main() {\n'
                    '    fsa_host_stack_t *st = fsa_host_create(nullptr, nullptr, nullptr);\n'
                    '    if (!st) return 1;\n'
                    '    tcpip_sock_ctx_t ctx;\n'
                    '    if (tcpip_sock_init(&ctx, st) != 0) return 2;\n'
                    '    fsa_host_destroy(st, 0);\n'
                    '    return 0;\n'
                    '}\n',
                    encoding='utf-8',
                )
                subprocess.run(
                    [
                        cxx, '-std=c++17', '-Wall', '-Wextra', '-Werror', '-O2',
                        '-DFSA_HOST_NO_SYS=1',
                        f'-I{ROOT / "code/include"}', f'-I{ROOT / "code/generated/stack"}',
                        str(cpp_src), fast_build['nosys_archive'], '-o', str(cpp_bin),
                    ],
                    check=True,
                )
                subprocess.run([str(cpp_bin)], capture_output=True, text=True, timeout=30, check=True)

            # 7. Standalone release package build, SHA256SUMS, archive hygiene, and smoke check
            import tarfile
            rel_out = troot / 'release_out'
            rel_res = package_release.package_release(rel_out, version='1.1.0', cc=cc)
            self.assertEqual(rel_res['status'], 'pass')
            self.assertTrue(Path(rel_res['tarball']).is_file())
            self.assertTrue(Path(rel_res['zip']).is_file())
            self.assertTrue(Path(rel_res['sha256sums']).is_file())
            self.assertTrue(rel_res['smoke']['c99_nosys'])
            self.assertTrue(rel_res['smoke']['c99_posix'])
            self.assertTrue(rel_res['smoke']['freertos_stubs'])
            with tarfile.open(rel_res['tarball'], 'r:gz') as tf:
                names = tf.getnames()
            self.assertIn('formal-tcpip-1.1.0/LICENSE', names)
            self.assertIn('formal-tcpip-1.1.0/CMakeLists.txt', names)
            self.assertFalse(any('/spec/' in n or '/model/' in n or '/formal/' in n or '/tests/' in n or '/demo/' in n or '/profiles/' in n or '/tv/' in n for n in names))

    def test_nfr_profiles_and_bounds_cert_standalone(self):
        nfr_res = check_nfr.check_nfr()
        self.assertEqual(nfr_res['status'], 'pass')
        self.assertGreater(nfr_res['proof_elided_ops_total'], 0)
        self.assertEqual(sorted(nfr_res['profiles'].keys()), ['cortex-m3', 'standard', 'tiny'])

    def test_system_composition_dag_and_tap_compile(self):
        comp_res = subprocess.run(
            [sys.executable, str(ROOT / 'formal/stack/verify_system_composition.py')],
            capture_output=True, text=True, timeout=30, check=True,
        )
        comp_data = json.loads(comp_res.stdout)
        self.assertEqual(comp_data['status'], 'pass')
        self.assertEqual(comp_data['modules'], 18)
        self.assertEqual(comp_data['cycles'], [])
        self.assertEqual(comp_data['errors'], [])

        with tempfile.TemporaryDirectory(prefix='tcpip-tap-ut-') as tmp:
            tap_res = subprocess.run(
                [sys.executable, str(ROOT / 'demo/tap_interop.py'), '--out', tmp],
                capture_output=True, text=True, timeout=60, check=True,
            )
            self.assertEqual(tap_res.returncode, 0)

        with tempfile.TemporaryDirectory(prefix='tcpip-cm3-ut-') as tmp:
            cm3_res = subprocess.run(
                [sys.executable, str(ROOT / 'demo/cortex_m_check.py'), '--out', tmp],
                capture_output=True, text=True, timeout=60, check=True,
            )
            self.assertEqual(cm3_res.returncode, 0)

        with tempfile.TemporaryDirectory(prefix='tcpip-httptls-ut-') as tmp:
            ht_res = subprocess.run(
                [sys.executable, str(ROOT / 'demo/http_tls_interop.py'), '--out', tmp],
                capture_output=True, text=True, timeout=60, check=True,
            )
            self.assertEqual(ht_res.returncode, 0)


if __name__ == '__main__':
    unittest.main()
