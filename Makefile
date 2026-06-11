CC := gcc

CFLAGS_BASE    := -Wall -Wextra -Werror -Wpedantic -std=c11 -D_GNU_SOURCE
CFLAGS_DEBUG   := $(CFLAGS_BASE) -O0 -g -fsanitize=address,undefined -DDEBUG
CFLAGS_RELEASE := $(CFLAGS_BASE) -O2 -DNDEBUG

CFLAGS ?= $(CFLAGS_RELEASE)

export CC CFLAGS

.PHONY: help all test-payloads tests stager syntax-check debug release clean test-e2e-sleeper test-stager test-stager-stage2

.DEFAULT_GOAL := help

help:
	@echo "Apnea build system"
	@echo ""
	@echo "Targets:"
	@echo "  all              Build everything (syntax-check + test-payloads + tests)"
	@echo "  test-payloads    Build test ELF payloads (hello_static, hello_pie, sleeper)"
	@echo "  tests            Build test harnesses (test_elf_parser, ...)"
	@echo "  syntax-check     Verify syntax of common/*.h"
	@echo "  debug            Build all in debug mode (-O0 -g -fsanitize -DDEBUG)"
	@echo "  release          Build all in release mode (-O2 -DNDEBUG)"
	@echo "  test-e2e-sleeper Run E2E test: loader executes sleeper payload (Phase 9.4)"
	@echo "  stager           Build the x86_64 stager shellcode (Phase 10)"
	@echo "  test-stager      Build + smoke-test the stager"
	@echo "  clean            Remove build artifacts"
	@echo "  help             Show this message (default)"

all: syntax-check test-payloads tests stager

test-payloads:
	$(MAKE) -C test/payloads

tests:
	$(MAKE) -C test

stager:
	$(MAKE) -C stager

test-stager:
	$(MAKE) -C stager test

test-stager-stage2:
	$(MAKE) -C stager test-stage2

syntax-check:
	@echo "Syntax-checking project headers ..."
	@for h in common/*.h loader/*.h crypto/*.h sleep/*.h; do \
		echo "  $$h (release)"; \
		$(CC) -fsyntax-only -x c $(CFLAGS_RELEASE) -c $$h; \
		echo "  $$h (debug)"; \
		$(CC) -fsyntax-only -x c $(CFLAGS_DEBUG) -c $$h; \
	done
	@echo "All headers OK."

debug:
	$(MAKE) CFLAGS="$(CFLAGS_DEBUG)" all

release:
	$(MAKE) CFLAGS="$(CFLAGS_RELEASE)" all

test-e2e-sleeper:
	@./test/test_loader ./test/payloads/sleeper \
		&& echo "[PASS] e2e sleeper: loader → sleeper → sleep cycle → exit" \
		|| (echo "[FAIL] e2e sleeper"; exit 1)

clean:
	$(MAKE) -C test/payloads clean
	$(MAKE) -C test clean
	$(MAKE) -C stager clean
