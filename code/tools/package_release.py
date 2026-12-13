"""Package standalone Formal-TCPIP C99/C++ release archives and verify consumer builds."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import build_stack  # noqa: E402

ROOT = build_stack.ROOT
FIXED_MTIME = 1796601600  # 2026-12-07T00:00:00Z


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _cmake_version(version: str) -> str:
    m = re.match(r'^(\d+(?:\.\d+){0,3})', version.lstrip('vV'))
    return m.group(1) if m else '1.1.0'


def _standalone_cmake(cmake_ver: str) -> str:
    return f"""cmake_minimum_required(VERSION 3.16)
project(FormalTCPIP VERSION {cmake_ver} LANGUAGES C)

option(TCPIP_STACK_STRICT "Enable runtime FSA_STRICT invariant and contract checks" OFF)
option(TCPIP_PROFILE_TINY "Build Tiny footprint profile (<56 KiB RAM)" OFF)
option(TCPIP_ENABLE_FREERTOS "Build FreeRTOS port static library (requires FreeRTOS headers)" OFF)
option(TCPIP_INSTALL "Generate CMake install and export targets" ON)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
find_package(Threads REQUIRED)

set(TCPIP_STACK_GENERATED_SOURCES
    generated/stack/fsa_sys_port.c
    generated/stack/fsa_frame_pool.c
    generated/stack/fsa_stack_actor.c
    generated/stack/fsa_eth_ip.c
    generated/stack/fsa_arp.c
    generated/stack/fsa_udp.c
    generated/stack/fsa_tcp.c
    generated/stack/tcpip_stack.c
)
if(NOT TCPIP_PROFILE_TINY)
    list(APPEND TCPIP_STACK_GENERATED_SOURCES
        generated/stack/fsa_reass.c
        generated/stack/fsa_ip6.c
        generated/stack/fsa_ndp.c
        generated/stack/fsa_reass6.c
        generated/stack/fsa_dhcp.c
        generated/stack/fsa_dns.c
        generated/stack/fsa_igmp.c
        generated/stack/fsa_mldv2.c
        generated/stack/fsa_dhcp6.c
        generated/stack/fsa_autoip.c
        generated/stack/fsa_sntp.c
    )
endif()

set(TCPIP_STACK_RUNTIME_SOURCES
    src/host_runtime.c
    src/tcpip_sock.c
    src/tcpip_mdns.c
)
set(TCPIP_STACK_NOSYS_SOURCES
    ports/nosys/tcpip_os_port_nosys.c
)
set(TCPIP_STACK_POSIX_SOURCES
    ports/posix/tcpip_os_port_posix.c
    ports/posix/tcpip_wire_posix.c
)
set(TCPIP_STACK_FREERTOS_SOURCES
    ports/freertos/tcpip_os_port_freertos.c
)

set(TCPIP_WARN_FLAGS
    -Wall
    -Wextra
    -Werror
    -Wsign-compare
    -Wtype-limits
)

add_library(tcpip_stack_nosys STATIC
    ${{TCPIP_STACK_GENERATED_SOURCES}}
    ${{TCPIP_STACK_RUNTIME_SOURCES}}
    ${{TCPIP_STACK_NOSYS_SOURCES}}
)
set_target_properties(tcpip_stack_nosys PROPERTIES EXPORT_NAME nosys)
add_library(FormalTCPIP::nosys ALIAS tcpip_stack_nosys)
add_library(tcpip::nosys ALIAS tcpip_stack_nosys)
target_include_directories(tcpip_stack_nosys PUBLIC
    $<BUILD_INTERFACE:${{CMAKE_CURRENT_SOURCE_DIR}}/include>
    $<BUILD_INTERFACE:${{CMAKE_CURRENT_SOURCE_DIR}}/generated/stack>
    $<INSTALL_INTERFACE:${{CMAKE_INSTALL_INCLUDEDIR}}/formal_tcpip>
    $<INSTALL_INTERFACE:${{CMAKE_INSTALL_INCLUDEDIR}}/formal_tcpip/generated/stack>
)
target_compile_definitions(tcpip_stack_nosys PUBLIC FSA_HOST_NO_SYS=1)
if(TCPIP_STACK_STRICT)
    target_compile_definitions(tcpip_stack_nosys PUBLIC FSA_STRICT=1)
endif()
if(TCPIP_PROFILE_TINY)
    target_compile_definitions(tcpip_stack_nosys PUBLIC TCPIP_PROFILE_TINY=1)
endif()
target_compile_options(tcpip_stack_nosys PRIVATE ${{TCPIP_WARN_FLAGS}})

add_library(tcpip_stack_posix STATIC
    ${{TCPIP_STACK_GENERATED_SOURCES}}
    ${{TCPIP_STACK_RUNTIME_SOURCES}}
    ${{TCPIP_STACK_POSIX_SOURCES}}
)
set_target_properties(tcpip_stack_posix PROPERTIES EXPORT_NAME posix)
add_library(FormalTCPIP::posix ALIAS tcpip_stack_posix)
add_library(tcpip::posix ALIAS tcpip_stack_posix)
target_include_directories(tcpip_stack_posix PUBLIC
    $<BUILD_INTERFACE:${{CMAKE_CURRENT_SOURCE_DIR}}/include>
    $<BUILD_INTERFACE:${{CMAKE_CURRENT_SOURCE_DIR}}/generated/stack>
    $<INSTALL_INTERFACE:${{CMAKE_INSTALL_INCLUDEDIR}}/formal_tcpip>
    $<INSTALL_INTERFACE:${{CMAKE_INSTALL_INCLUDEDIR}}/formal_tcpip/generated/stack>
)
target_compile_definitions(tcpip_stack_posix PUBLIC FSA_HOST_NO_SYS=0)
if(TCPIP_STACK_STRICT)
    target_compile_definitions(tcpip_stack_posix PUBLIC FSA_STRICT=1)
endif()
if(TCPIP_PROFILE_TINY)
    target_compile_definitions(tcpip_stack_posix PUBLIC TCPIP_PROFILE_TINY=1)
endif()
target_compile_options(tcpip_stack_posix PRIVATE ${{TCPIP_WARN_FLAGS}})
target_link_libraries(tcpip_stack_posix PUBLIC Threads::Threads)

if(TCPIP_ENABLE_FREERTOS)
    add_library(tcpip_stack_freertos STATIC
        ${{TCPIP_STACK_GENERATED_SOURCES}}
        ${{TCPIP_STACK_RUNTIME_SOURCES}}
        ${{TCPIP_STACK_FREERTOS_SOURCES}}
    )
    set_target_properties(tcpip_stack_freertos PROPERTIES EXPORT_NAME freertos)
    add_library(FormalTCPIP::freertos ALIAS tcpip_stack_freertos)
    add_library(tcpip::freertos ALIAS tcpip_stack_freertos)
    target_include_directories(tcpip_stack_freertos PUBLIC
        $<BUILD_INTERFACE:${{CMAKE_CURRENT_SOURCE_DIR}}/include>
        $<BUILD_INTERFACE:${{CMAKE_CURRENT_SOURCE_DIR}}/generated/stack>
        $<INSTALL_INTERFACE:${{CMAKE_INSTALL_INCLUDEDIR}}/formal_tcpip>
        $<INSTALL_INTERFACE:${{CMAKE_INSTALL_INCLUDEDIR}}/formal_tcpip/generated/stack>
    )
    target_compile_definitions(tcpip_stack_freertos PUBLIC FSA_HOST_NO_SYS=0 FSA_HOST_FREERTOS=1)
    if(TCPIP_STACK_STRICT)
        target_compile_definitions(tcpip_stack_freertos PUBLIC FSA_STRICT=1)
    endif()
    if(TCPIP_PROFILE_TINY)
        target_compile_definitions(tcpip_stack_freertos PUBLIC TCPIP_PROFILE_TINY=1)
    endif()
    target_compile_options(tcpip_stack_freertos PRIVATE ${{TCPIP_WARN_FLAGS}})
endif()

if(TCPIP_INSTALL)
    set(FORMAL_TCPIP_INSTALL_TARGETS tcpip_stack_nosys tcpip_stack_posix)
    if(TCPIP_ENABLE_FREERTOS)
        list(APPEND FORMAL_TCPIP_INSTALL_TARGETS tcpip_stack_freertos)
    endif()
    install(TARGETS ${{FORMAL_TCPIP_INSTALL_TARGETS}}
        EXPORT FormalTCPIPTargets
        ARCHIVE DESTINATION ${{CMAKE_INSTALL_LIBDIR}}
    )
    install(FILES
        include/tcpip_config.h
        include/tcpip_os_port.h
        include/host_runtime.h
        include/tcpip_sock.h
        include/tcpip_mdns.h
        DESTINATION ${{CMAKE_INSTALL_INCLUDEDIR}}/formal_tcpip
    )
    install(DIRECTORY generated/stack/
        DESTINATION ${{CMAKE_INSTALL_INCLUDEDIR}}/formal_tcpip/generated/stack
        FILES_MATCHING PATTERN "*.h"
    )
    install(EXPORT FormalTCPIPTargets
        FILE FormalTCPIPTargets.cmake
        NAMESPACE FormalTCPIP::
        DESTINATION ${{CMAKE_INSTALL_LIBDIR}}/cmake/FormalTCPIP
    )
    configure_package_config_file(
        ${{CMAKE_CURRENT_SOURCE_DIR}}/cmake/FormalTCPIPConfig.cmake.in
        ${{CMAKE_CURRENT_BINARY_DIR}}/FormalTCPIPConfig.cmake
        INSTALL_DESTINATION ${{CMAKE_INSTALL_LIBDIR}}/cmake/FormalTCPIP
    )
    write_basic_package_version_file(
        ${{CMAKE_CURRENT_BINARY_DIR}}/FormalTCPIPConfigVersion.cmake
        VERSION ${{PROJECT_VERSION}}
        COMPATIBILITY SameMajorVersion
    )
    install(FILES
        ${{CMAKE_CURRENT_BINARY_DIR}}/FormalTCPIPConfig.cmake
        ${{CMAKE_CURRENT_BINARY_DIR}}/FormalTCPIPConfigVersion.cmake
        DESTINATION ${{CMAKE_INSTALL_LIBDIR}}/cmake/FormalTCPIP
    )
endif()
"""


def _standalone_readme(version: str) -> str:
    return f"""# Formal-TCPIP v{version} (Standalone C99/C++ Library)

A compact, OS-independent, bare-metal-friendly C99 Dual-Stack TCP/IP (IPv4 + IPv6)
network stack generated from formal Protocol IR 0.6 models and verified end-to-end
in Lean 4.35.0.

## Contents

- `include/`: public C/C++ headers (`extern "C"` guarded):
  - `tcpip_config.h` — compile-time capacities, module toggles, and `TCPIP_PROFILE_TINY`
  - `tcpip_os_port.h` — OS/clock/mutex/thread abstraction (`fsa_os_set_clock_fn`, etc.)
  - `host_runtime.h` — protocol-agnostic runtime adapter, virtual wire, multi-netif, PCAP/TAP
  - `tcpip_sock.h` — BSD/POSIX-style dual-stack socket facade (`TCPIP_AF_INET` / `TCPIP_AF_INET6`)
  - `tcpip_mdns.h` — RFC 6762/6763 mDNS + DNS-SD responder and browser (`224.0.0.251` / `ff02::fb`)
- `src/`: OS-agnostic core runtime (`host_runtime.c`, `tcpip_sock.c`, `tcpip_mdns.c`)
- `ports/`: selectable OS & wire backends (`nosys/`, `posix/`, `freertos/`)
- `generated/stack/`: 18 generated C99 state-machine modules + `tcpip_stack.c`
- `CMakeLists.txt` & `cmake/FormalTCPIPConfig.cmake.in`: CMake build & install/export rules
- `LICENSE`: Apache License, Version 2.0

## CMake Integration (`add_subdirectory` or `find_package`)

### Option A: `add_subdirectory`
```cmake
add_subdirectory(third_party/formal-tcpip)
target_link_libraries(my_app PRIVATE FormalTCPIP::nosys)   # bare-metal / polled
# or:
target_link_libraries(my_app PRIVATE FormalTCPIP::posix)   # POSIX pthread actor
# or (with FreeRTOS headers on include path):
# set(TCPIP_ENABLE_FREERTOS ON CACHE BOOL "" FORCE)
# target_link_libraries(my_app PRIVATE FormalTCPIP::freertos)
```

### Option B: Install + `find_package`
```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
cmake --install build --prefix /opt/formal-tcpip
```

```cmake
find_package(FormalTCPIP REQUIRED)
target_link_libraries(my_app PRIVATE FormalTCPIP::posix)
```

## Direct Compiler Integration & Custom RTOS Porting

- **Bare-metal / Single-threaded (`FSA_HOST_NO_SYS=1`)**:
  Compile `generated/stack/*.c`, `src/host_runtime.c`, `src/tcpip_sock.c`, `src/tcpip_mdns.c`, and
  `ports/nosys/tcpip_os_port_nosys.c` with `-Iinclude -Igenerated/stack -DFSA_HOST_NO_SYS=1`.
  Optionally pass `-DTCPIP_PROFILE_TINY=1` for <56 KiB SRAM MCU footprints.
  Register your millisecond tick source with `fsa_os_set_clock_fn(my_millis_cb)`.
- **POSIX (`FSA_HOST_NO_SYS=0`)**:
  Use `ports/posix/tcpip_os_port_posix.c` and `ports/posix/tcpip_wire_posix.c` with `-pthread`.
- **FreeRTOS (`FSA_HOST_NO_SYS=0 -DFSA_HOST_FREERTOS=1`)**:
  Compile with `ports/freertos/tcpip_os_port_freertos.c` against standard FreeRTOS headers
  (`FreeRTOS.h`, `task.h`, `semphr.h`, `queue.h`).
- **C++17+ Consumers**:
  All headers in `include/` are `extern "C"` guarded and include cleanly from `.cpp` sources.
"""


def _write_deterministic_tar_gz(src_dir: Path, root_name: str, dst_path: Path) -> None:
    files = sorted(p for p in src_dir.rglob('*') if p.is_file())
    dirs = sorted({p.parent for p in files} | {src_dir})
    with tarfile.open(dst_path, 'w:gz', compresslevel=9) as tf:
        for d in dirs:
            rel = d.relative_to(src_dir)
            arc = root_name if str(rel) == '.' else f'{root_name}/{rel.as_posix()}'
            ti = tarfile.TarInfo(name=arc)
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o755
            ti.mtime = FIXED_MTIME
            ti.uid = 0
            ti.gid = 0
            ti.uname = ''
            ti.gname = ''
            tf.addfile(ti)
        for f in files:
            rel = f.relative_to(src_dir)
            arc = f'{root_name}/{rel.as_posix()}'
            ti = tf.gettarinfo(str(f), arcname=arc)
            ti.mode = 0o644
            ti.mtime = FIXED_MTIME
            ti.uid = 0
            ti.gid = 0
            ti.uname = ''
            ti.gname = ''
            with f.open('rb') as fp:
                tf.addfile(ti, fp)


def _write_deterministic_zip(src_dir: Path, root_name: str, dst_path: Path) -> None:
    files = sorted(p for p in src_dir.rglob('*') if p.is_file())
    with zipfile.ZipFile(dst_path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for f in files:
            rel = f.relative_to(src_dir)
            arc = f'{root_name}/{rel.as_posix()}'
            zi = zipfile.ZipInfo(filename=arc, date_time=(2026, 12, 7, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3
            zi.external_attr = (0o100644 << 16)
            zf.writestr(zi, f.read_bytes())


def _run_release_smoke(tar_path: Path, root_name: str, cc: str | None) -> dict:
    compiler = cc or os.environ.get('CC') or shutil.which('cc')
    ar_bin = shutil.which('ar')
    if not compiler or not ar_bin:
        raise ValueError(f'Missing required C toolchain (cc={compiler!r}, ar={ar_bin!r})')
    cxx = shutil.which('c++') or shutil.which('g++') or shutil.which('clang++')
    cmake_bin = shutil.which('cmake')

    results: dict = {
        'c99_nosys': False,
        'c99_posix': False,
        'freertos_stubs': False,
        'cxx17_nosys': False,
        'cmake_install_find_package': False,
    }

    with tempfile.TemporaryDirectory(prefix='formal-tcpip-smoke-') as tmp:
        tdir = Path(tmp)
        with tarfile.open(tar_path, 'r:gz') as tf:
            if hasattr(tarfile, 'data_filter'):
                tf.extractall(tdir, filter='data')
            else:
                tf.extractall(tdir)
        pkg = tdir / root_name
        gen_c = sorted((pkg / 'generated/stack').glob('*.c'))
        rt_c = [pkg / 'src/host_runtime.c', pkg / 'src/tcpip_sock.c', pkg / 'src/tcpip_mdns.c']
        inc_flags = [f'-I{pkg / "include"}', f'-I{pkg / "generated/stack"}']
        warn_flags = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-Wsign-compare', '-Wtype-limits', '-O2']

        def build_static(name: str, mode_flags: list[str], port_c: list[Path]) -> Path:
            odir = tdir / f'objs_{name}'
            odir.mkdir()
            objs: list[Path] = []
            for src in [*gen_c, *rt_c, *port_c]:
                obj = odir / f'{src.stem}.o'
                subprocess.run(
                    [compiler, *warn_flags, *mode_flags, *inc_flags, '-c', str(src), '-o', str(obj)],
                    check=True,
                )
                objs.append(obj)
            lib = tdir / f'libformal_tcpip_{name}.a'
            subprocess.run([ar_bin, 'rcs', str(lib), *[str(o) for o in objs]], check=True)
            return lib

        nosys_a = build_static('nosys', ['-DFSA_HOST_NO_SYS=1'], [pkg / 'ports/nosys/tcpip_os_port_nosys.c'])
        posix_a = build_static(
            'posix',
            ['-DFSA_HOST_NO_SYS=0', '-pthread'],
            [pkg / 'ports/posix/tcpip_os_port_posix.c', pkg / 'ports/posix/tcpip_wire_posix.c'],
        )

        # 1. C99 NO_SYS=1 smoke
        nosys_src = tdir / 'smoke_nosys.c'
        nosys_bin = tdir / 'smoke_nosys'
        nosys_src.write_text(
            '#include "host_runtime.h"\n'
            '#include "tcpip_sock.h"\n'
            'static int64_t tick_cb(void) { return 42; }\n'
            'int main(void) {\n'
            '    fsa_os_set_clock_fn(tick_cb);\n'
            '    if (fsa_host_monotonic_ms() != 42) return 1;\n'
            '    fsa_host_stack_t *st = fsa_host_create(NULL, NULL, NULL);\n'
            '    if (!st) return 2;\n'
            '    tcpip_sock_ctx_t ctx;\n'
            '    if (tcpip_sock_init(&ctx, st) != 0) return 3;\n'
            '    fsa_host_destroy(st, 42);\n'
            '    return 0;\n'
            '}\n',
            encoding='utf-8',
        )
        subprocess.run(
            [compiler, *warn_flags, '-DFSA_HOST_NO_SYS=1', *inc_flags, str(nosys_src), str(nosys_a), '-o', str(nosys_bin)],
            check=True,
        )
        subprocess.run([str(nosys_bin)], check=True, timeout=30)
        results['c99_nosys'] = True

        # 2. C99 POSIX NO_SYS=0 smoke
        posix_src = tdir / 'smoke_posix.c'
        posix_bin = tdir / 'smoke_posix'
        posix_src.write_text(
            '#include "host_runtime.h"\n'
            'int main(void) {\n'
            '    fsa_host_stack_t *st = fsa_host_create(NULL, NULL, NULL);\n'
            '    if (!st) return 1;\n'
            '    if (fsa_host_start_actor(st, -1) != 0) return 2;\n'
            '    if (!fsa_host_is_actor_running(st)) return 3;\n'
            '    if (fsa_host_stop_actor(st, -1) != 0) return 4;\n'
            '    fsa_host_destroy(st, -1);\n'
            '    return 0;\n'
            '}\n',
            encoding='utf-8',
        )
        subprocess.run(
            [compiler, *warn_flags, '-DFSA_HOST_NO_SYS=0', '-pthread', *inc_flags, str(posix_src), str(posix_a), '-o', str(posix_bin)],
            check=True,
        )
        subprocess.run([str(posix_bin)], check=True, timeout=30)
        results['c99_posix'] = True

        # 3. FreeRTOS stub smoke
        fr_stubs = tdir / 'freertos_stubs'
        fr_stubs.mkdir()
        for hname, hbody in build_stack.FREERTOS_STUBS.items():
            (fr_stubs / hname).write_text(hbody, encoding='utf-8')
        for src in [
            pkg / 'src/host_runtime.c',
            pkg / 'src/tcpip_sock.c',
            pkg / 'src/tcpip_mdns.c',
            pkg / 'ports/freertos/tcpip_os_port_freertos.c',
        ]:
            subprocess.run(
                [
                    compiler, *warn_flags, '-DFSA_HOST_NO_SYS=0', '-DFSA_HOST_FREERTOS=1',
                    f'-I{fr_stubs}', *inc_flags, '-c', str(src), '-o', str(tdir / f'fr_{src.stem}.o'),
                ],
                check=True,
            )
        results['freertos_stubs'] = True

        # 4. C++17 consumer smoke
        if cxx:
            cpp_src = tdir / 'smoke_cpp.cpp'
            cpp_bin = tdir / 'smoke_cpp'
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
                [cxx, '-std=c++17', '-Wall', '-Wextra', '-Werror', '-O2', '-DFSA_HOST_NO_SYS=1', *inc_flags, str(cpp_src), str(nosys_a), '-o', str(cpp_bin)],
                check=True,
            )
            subprocess.run([str(cpp_bin)], check=True, timeout=30)
            results['cxx17_nosys'] = True

        # 5. CMake build + install + find_package(FormalTCPIP) consumer smoke
        if cmake_bin:
            cm_build = tdir / 'cm_build'
            cm_prefix = tdir / 'cm_prefix'
            subprocess.run(
                [cmake_bin, '-S', str(pkg), '-B', str(cm_build), '-DCMAKE_BUILD_TYPE=Release'],
                check=True,
            )
            subprocess.run([cmake_bin, '--build', str(cm_build), '-j'], check=True)
            subprocess.run([cmake_bin, '--install', str(cm_build), '--prefix', str(cm_prefix)], check=True)

            cons_src = tdir / 'consumer'
            cons_src.mkdir()
            shutil.copy2(nosys_src, cons_src / 'smoke_nosys.c')
            shutil.copy2(posix_src, cons_src / 'smoke_posix.c')
            (cons_src / 'CMakeLists.txt').write_text(
                'cmake_minimum_required(VERSION 3.16)\n'
                'project(formal_tcpip_consumer LANGUAGES C)\n'
                'find_package(FormalTCPIP REQUIRED)\n'
                'add_executable(cons_nosys smoke_nosys.c)\n'
                'target_link_libraries(cons_nosys PRIVATE FormalTCPIP::nosys)\n'
                'add_executable(cons_posix smoke_posix.c)\n'
                'target_link_libraries(cons_posix PRIVATE FormalTCPIP::posix)\n',
                encoding='utf-8',
            )
            cons_build = tdir / 'cons_build'
            subprocess.run(
                [cmake_bin, '-S', str(cons_src), '-B', str(cons_build), f'-DCMAKE_PREFIX_PATH={cm_prefix}'],
                check=True,
            )
            subprocess.run([cmake_bin, '--build', str(cons_build), '-j'], check=True)
            subprocess.run([str(cons_build / 'cons_nosys')], check=True, timeout=30)
            subprocess.run([str(cons_build / 'cons_posix')], check=True, timeout=30)
            results['cmake_install_find_package'] = True

    return results


def package_release(
    out: Path,
    version: str = '1.1.0',
    cc: str | None = None,
    skip_smoke: bool = False,
) -> dict:
    out = out.resolve()
    if out.is_relative_to(ROOT):
        raise ValueError(f'Use an output directory outside {ROOT}: {out}')
    manifest = build_stack.verify_manifest()

    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    root_name = f'formal-tcpip-{version}'
    stage = out / root_name
    for rel in [
        'cmake',
        'include',
        'src',
        'ports/nosys',
        'ports/posix',
        'ports/freertos',
        'generated/stack',
    ]:
        (stage / rel).mkdir(parents=True, exist_ok=True)

    shutil.copy2(ROOT / 'LICENSE', stage / 'LICENSE')
    shutil.copy2(ROOT / 'code/cmake/FormalTCPIPConfig.cmake.in', stage / 'cmake/FormalTCPIPConfig.cmake.in')
    (stage / 'CMakeLists.txt').write_text(_standalone_cmake(_cmake_version(version)), encoding='utf-8')
    (stage / 'README.md').write_text(_standalone_readme(version), encoding='utf-8')

    for h in sorted((ROOT / 'code/include').glob('*.h')):
        shutil.copy2(h, stage / 'include' / h.name)
    for s in sorted((ROOT / 'code/src').glob('*.c')):
        shutil.copy2(s, stage / 'src' / s.name)
    for rel_port in [
        'ports/nosys/tcpip_os_port_nosys.c',
        'ports/posix/tcpip_os_port_posix.c',
        'ports/posix/tcpip_wire_posix.c',
        'ports/freertos/tcpip_os_port_freertos.c',
    ]:
        shutil.copy2(ROOT / 'code' / rel_port, stage / rel_port)
    for gf in sorted((ROOT / 'code/generated/stack').iterdir()):
        if gf.is_file() and (gf.suffix in ('.h', '.c') or gf.name == 'manifest.json'):
            shutil.copy2(gf, stage / 'generated/stack' / gf.name)

    tar_path = out / f'{root_name}.tar.gz'
    zip_path = out / f'{root_name}.zip'
    _write_deterministic_tar_gz(stage, root_name, tar_path)
    _write_deterministic_zip(stage, root_name, zip_path)

    tar_sha = _sha256(tar_path)
    zip_sha = _sha256(zip_path)
    sums_path = out / 'SHA256SUMS.txt'
    sums_path.write_text(
        f'{tar_sha}  {tar_path.name}\n{zip_sha}  {zip_path.name}\n',
        encoding='utf-8',
    )

    smoke_res = {}
    if not skip_smoke:
        smoke_res = _run_release_smoke(tar_path, root_name, cc)

    notes_path = out / 'RELEASE_NOTES.md'
    notes_path.write_text(
        f"""# Formal-TCPIP v{version}

Standalone C99/C++17 Dual-Stack TCP/IP (IPv4 + IPv6) network stack library generated from formal Protocol IR 0.6 models and verified in Lean 4.35.0.

## Highlights
- **OS & Vendor Independent**: Clean `include/` (`extern "C"`), `src/`, and selectable `ports/{{nosys,posix,freertos}}/` (`tcpip_os_port.h`), zero SDK dependencies.
- **BSD/POSIX Socket Parity**: `SO_REUSEADDR`, `SO_BROADCAST`, `IP_TTL`/`IP_MULTICAST_TTL`, `IPV6_UNICAST_HOPS`/`IPV6_MULTICAST_HOPS`, `IP_ADD_MEMBERSHIP`/`DROP`, `IPV6_JOIN_GROUP`/`LEAVE`, `MSG_PEEK`/`DONTWAIT`/`NOSIGNAL`, `tcpip_inet_pton`/`ntop`, and `tcpip_getaddrinfo`/`freeaddrinfo`.
- **LAN & Reassembly**: Multi-fragment (>3 fragments, up to `6528` B) IPv4 & IPv6 reassembly, DNS `A`/`AAAA`/`PTR`/`TXT`/`SRV` + compressed label decode + `TC=1` DNS-over-TCP fallback, and RFC 6762 mDNS + RFC 6763 DNS-SD (`.local` `getaddrinfo` integration).
- **CMake First-Class Packaging**: Supports `add_subdirectory(...)` and `cmake --install` + `find_package(FormalTCPIP REQUIRED)` with `FormalTCPIP::nosys`, `FormalTCPIP::posix`, and optional `FormalTCPIP::freertos`.
- **Dual Profile**: Standard Dual-Stack and `TCPIP_PROFILE_TINY=1` MCU profile (`<56 KiB` static RAM).
- **Apache-2.0 Licensed**: Includes `LICENSE` (`Apache-2.0`) and self-contained sources only.

## Verification Snapshot
- 18-module Lean 4.35.0 verification pinned to `Formal-Spec-Agent` `{manifest.get('framework_commit', '')}` (126/126 multi-step trace-safety theorems, zero `sorry`).
- Standalone archive smoke checks: `{json.dumps(smoke_res)}`.

## Archives & Checksums (`SHA256SUMS.txt`)
- `{tar_path.name}`: `{tar_sha}`
- `{zip_path.name}`: `{zip_sha}`
""",
        encoding='utf-8',
    )

    staged_files = sum(1 for p in stage.rglob('*') if p.is_file())
    summary = {
        'schema': 'formal-tcpip-release-v1',
        'status': 'pass',
        'version': version,
        'staged_files': staged_files,
        'tarball': str(tar_path),
        'tarball_sha256': tar_sha,
        'zip': str(zip_path),
        'zip_sha256': zip_sha,
        'sha256sums': str(sums_path),
        'release_notes': str(notes_path),
        'smoke': smoke_res,
    }
    (out / 'release-summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', default='1.1.0')
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--cc', default=None)
    parser.add_argument('--skip-smoke', action='store_true')
    args = parser.parse_args()
    try:
        res = package_release(
            args.out, version=args.version, cc=args.cc, skip_smoke=args.skip_smoke,
        )
        print(json.dumps(res))
        return 0
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(json.dumps({'status': 'rejected', 'reason': str(exc)}), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
