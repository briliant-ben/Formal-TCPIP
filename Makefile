.DEFAULT_GOAL := help
.PHONY: help test stack-build stack-tiny stack-cortex-m stack-test stack-asan stack-tsan stack-fuzz stack-libfuzzer stack-cov stack-demo stack-bench stack-tap stack-http-tls stack-composition stack-nfr stack-tv-inventory stack-tv stack-tv-negative stack-tv-system stack-tv-cbmc stack-regen stack-formal stack-release clean

PYTHON ?= python3
LEAN ?= lean
CC ?= cc
CLANG ?= clang
MODULE ?= frame_pool
VERSION ?= 1.1.0
OUT ?= /tmp/tcpip-stack-out

CFLAGS_STACK := -std=c99 -Wall -Wextra -Werror -Wsign-compare -Wtype-limits -I code/include -I code/generated/stack

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
  ASAN_ENV := ASAN_OPTIONS=symbolize=0:detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=0
  TSAN_ENV := TSAN_OPTIONS=symbolize=0
else
  ASAN_ENV := ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1
  TSAN_ENV :=
endif

help:
	@echo "Formal-TCPIP targets (out-of-tree OUT=$(OUT)):"
	@echo "  make test"
	@echo "  make stack-build    OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-tiny     OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-cortex-m OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-test     OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-asan   OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-tsan   OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-fuzz      OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-libfuzzer OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-cov       OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-demo   OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-bench  OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-tap      OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-http-tls OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-composition"
	@echo "  make stack-nfr    [FRAMEWORK=../Formal-Spec-Agent]"
	@echo "  make stack-regen  FRAMEWORK=../Formal-Spec-Agent"
	@echo "  make stack-tv       MODULE=frame_pool FRAMEWORK=../Formal-Spec-Agent LEAN=$(LEAN) OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-tv-negative FRAMEWORK=../Formal-Spec-Agent LEAN=$(LEAN) OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-tv-cbmc  FRAMEWORK=../Formal-Spec-Agent OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-formal FRAMEWORK=../Formal-Spec-Agent LEAN=$(LEAN) OUT=/tmp/tcpip-stack-out"
	@echo "  make stack-release VERSION=$(VERSION) OUT=/tmp/tcpip-stack-out"

test:
	$(PYTHON) -m unittest discover -s tests -v

stack-build:
	rm -rf "$(OUT)/build"
	$(PYTHON) code/tools/build_stack.py --cc "$(CC)" --out "$(OUT)/build" --run-size-check --check-freertos

stack-tiny:
	rm -rf "$(OUT)/tiny"
	$(PYTHON) code/tools/build_stack.py --cc "$(CC)" --out "$(OUT)/tiny" --tiny --run-size-check --check-freertos

stack-cortex-m:
	rm -rf "$(OUT)/cm3"
	$(PYTHON) demo/cortex_m_check.py --out "$(OUT)/cm3"

stack-test:
	rm -rf "$(OUT)/test-fast" "$(OUT)/test-strict"
	$(PYTHON) code/tools/build_stack.py --cc "$(CC)" --out "$(OUT)/test-fast" --run-size-check --check-freertos
	$(PYTHON) code/tools/build_stack.py --cc "$(CC)" --out "$(OUT)/test-strict" --extra-cflags="-DFSA_STRICT=1" --check-freertos
	$(CC) $(CFLAGS_STACK) -O2 -DFSA_HOST_NO_SYS=1 tests/stack_suite.c "$(OUT)/test-fast/libtcpip_stack_nosys.a" -o "$(OUT)/test-fast/suite_nosys"
	$(CC) $(CFLAGS_STACK) -O2 -DFSA_HOST_NO_SYS=0 -pthread tests/stack_suite.c "$(OUT)/test-fast/libtcpip_stack_posix.a" -o "$(OUT)/test-fast/suite_posix"
	$(CC) $(CFLAGS_STACK) -O2 -DFSA_STRICT=1 -DFSA_HOST_NO_SYS=1 tests/stack_suite.c "$(OUT)/test-strict/libtcpip_stack_nosys.a" -o "$(OUT)/test-strict/suite_nosys_strict"
	$(CC) $(CFLAGS_STACK) -O2 -DFSA_STRICT=1 -DFSA_HOST_NO_SYS=0 -pthread tests/stack_suite.c "$(OUT)/test-strict/libtcpip_stack_posix.a" -o "$(OUT)/test-strict/suite_posix_strict"
	"$(OUT)/test-fast/suite_nosys"
	"$(OUT)/test-fast/suite_posix"
	"$(OUT)/test-strict/suite_nosys_strict"
	"$(OUT)/test-strict/suite_posix_strict"

stack-asan:
	rm -rf "$(OUT)/asan"
	$(PYTHON) code/tools/build_stack.py --cc "$(CC)" --out "$(OUT)/asan" --opt=-O1 --extra-cflags="-g -DFSA_STRICT=1 -fsanitize=address,undefined -fno-omit-frame-pointer"
	$(CC) $(CFLAGS_STACK) -O1 -g -DFSA_STRICT=1 -fsanitize=address,undefined -fno-omit-frame-pointer -DFSA_HOST_NO_SYS=0 -pthread tests/stack_suite.c "$(OUT)/asan/libtcpip_stack_posix.a" -o "$(OUT)/asan/suite_asan"
	$(ASAN_ENV) "$(OUT)/asan/suite_asan"

stack-tsan:
	rm -rf "$(OUT)/tsan"
	$(PYTHON) code/tools/build_stack.py --cc "$(CC)" --out "$(OUT)/tsan" --opt=-O1 --extra-cflags="-g -fsanitize=thread -fno-omit-frame-pointer"
	$(CC) $(CFLAGS_STACK) -O1 -g -fsanitize=thread -fno-omit-frame-pointer -DFSA_HOST_NO_SYS=0 -pthread tests/stack_suite.c "$(OUT)/tsan/libtcpip_stack_posix.a" -o "$(OUT)/tsan/suite_tsan"
	$(TSAN_ENV) "$(OUT)/tsan/suite_tsan"

stack-fuzz:
	rm -rf "$(OUT)/fuzz"
	$(PYTHON) code/tools/build_stack.py --cc "$(CC)" --out "$(OUT)/fuzz" --opt=-O2 --extra-cflags="-g -DFSA_STRICT=1 -fsanitize=address,undefined -fno-omit-frame-pointer"
	$(CC) $(CFLAGS_STACK) -O2 -g -DFSA_STRICT=1 -DFSA_FUZZ_STANDALONE -DFSA_HOST_NO_SYS=1 -fsanitize=address,undefined -fno-omit-frame-pointer tests/stack_fuzz.c "$(OUT)/fuzz/libtcpip_stack_nosys.a" -o "$(OUT)/fuzz/stack_fuzz"
	$(ASAN_ENV) "$(OUT)/fuzz/stack_fuzz" --iters 20000

stack-libfuzzer:
	rm -rf "$(OUT)/libfuzzer"
	$(PYTHON) tests/run_libfuzzer.py --out "$(OUT)/libfuzzer" --runs 50000 --cc clang

stack-cov:
	rm -rf "$(OUT)/cov"
	$(PYTHON) tests/run_coverage.py --out "$(OUT)/cov" --cc clang

stack-tap:
	$(PYTHON) demo/tap_interop.py --out "$(OUT)/tap"

stack-http-tls:
	$(PYTHON) demo/http_tls_interop.py --out "$(OUT)/http-tls"

stack-composition:
	$(PYTHON) formal/stack/verify_system_composition.py

stack-tv-inventory:
	@test -n "$(FRAMEWORK)" || (echo "Set FRAMEWORK to Formal-Spec-Agent path"; exit 2)
	PYTHONPATH="$(FRAMEWORK)" $(PYTHON) -S -m formal_spec_agent tv-inventory model/tcpip-stack-system.json --gen-dir code/generated/stack --out code/tv/coverage-inventory.json --summary-md code/tv/coverage-summary.md

stack-tv:
	@test -n "$(FRAMEWORK)" || (echo "Set FRAMEWORK to Formal-Spec-Agent path"; exit 2)
	$(PYTHON) code/tools/run_tv.py --module "$(MODULE)" --framework "$(FRAMEWORK)" --lean "$(LEAN)" --clang "$(CLANG)" $(if $(BASE_OLEANS),--base-oleans "$(BASE_OLEANS)",) --out "$(OUT)/tv-$(MODULE)"

stack-tv-negative:
	@test -n "$(FRAMEWORK)" || (echo "Set FRAMEWORK to Formal-Spec-Agent path"; exit 2)
	$(PYTHON) code/tools/run_tv.py --negative --framework "$(FRAMEWORK)" --lean "$(LEAN)" --clang "$(CLANG)" --out "$(OUT)/tv-negative"

stack-tv-system:
	@test -n "$(FRAMEWORK)" || (echo "Set FRAMEWORK to Formal-Spec-Agent path"; exit 2)
	$(PYTHON) code/tools/run_tv.py --system --framework "$(FRAMEWORK)" --lean "$(LEAN)" --clang "$(CLANG)" --out "$(OUT)/tv-system"

stack-tv-cbmc:
	@test -n "$(FRAMEWORK)" || (echo "Set FRAMEWORK to Formal-Spec-Agent path"; exit 2)
	PYTHONPATH="$(FRAMEWORK)" $(PYTHON) -S -m formal_spec_agent tv-runtime-cbmc --runtime-header code/generated/stack/fsa_lib_runtime.h --out "$(OUT)/tv-cbmc" --clang "$(CLANG)" --run

stack-nfr:
	@if [ -n "$(FRAMEWORK)" ]; then \
	  $(PYTHON) code/tools/check_nfr.py --framework "$(FRAMEWORK)" --python "$(PYTHON)"; \
	else \
	  $(PYTHON) code/tools/check_nfr.py; \
	fi

stack-demo:
	rm -rf "$(OUT)/demo"
	CC="$(CC)" $(PYTHON) demo/stack_demo.py --out "$(OUT)/demo"

stack-bench:
	rm -rf "$(OUT)/bench"
	$(PYTHON) code/tools/build_stack.py --cc "$(CC)" --out "$(OUT)/bench" --opt=-O2
	$(CC) $(CFLAGS_STACK) -O2 -DFSA_HOST_NO_SYS=1 demo/stack_bench.c "$(OUT)/bench/libtcpip_stack_nosys.a" -o "$(OUT)/bench/stack_bench"
	"$(OUT)/bench/stack_bench"

stack-regen:
	@test -n "$(FRAMEWORK)" || (echo "Set FRAMEWORK to Formal-Spec-Agent path"; exit 2)
	$(PYTHON) code/tools/regenerate_stack.py --framework "$(FRAMEWORK)" --python "$(PYTHON)" --verify

stack-formal:
	@test -n "$(FRAMEWORK)" || (echo "Set FRAMEWORK to Formal-Spec-Agent path"; exit 2)
	rm -rf "$(OUT)/formal"
	$(PYTHON) formal/stack/check_stack.py --framework "$(FRAMEWORK)" --lean "$(LEAN)" --out "$(OUT)/formal"

stack-release:
	rm -rf "$(OUT)/release"
	$(PYTHON) code/tools/package_release.py --cc "$(CC)" --version "$(VERSION)" --out "$(OUT)/release"

clean:
	rm -rf "$(OUT)"
