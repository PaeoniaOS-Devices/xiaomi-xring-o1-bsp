# SPDX-License-Identifier: Apache-2.0
CC ?= gcc
BUILD_DIR ?= build
WARN_EXTRA := $(shell $(CC) -Werror -Wno-format-truncation -x c -c /dev/null -o /dev/null >/dev/null 2>&1 && printf '%s' -Wno-format-truncation)

BENCH_DIR := common/perf-standby/bench-suite
BENCH_SRCS := \
	$(BENCH_DIR)/src/dijun_bench_common.c \
	$(BENCH_DIR)/src/dijun_bench_cpu.c \
	$(BENCH_DIR)/src/dijun_bench_sched.c \
	$(BENCH_DIR)/src/dijun_bench_mm.c \
	$(BENCH_DIR)/src/dijun_bench_storage.c \
	$(BENCH_DIR)/src/dijun_bench_gfx.c \
	$(BENCH_DIR)/src/dijun_bench_selftest.c

.PHONY: all check hygiene host-tests clean

all: host-tests

hygiene:
	@GATE=""; \
	if [ -n "$$PAEONIA_ORG_GITHUB_DIR" ] && [ -f "$$PAEONIA_ORG_GITHUB_DIR/scripts/hygiene_gate.py" ]; then \
		GATE="$$PAEONIA_ORG_GITHUB_DIR/scripts/hygiene_gate.py"; \
	elif [ -f "../../PaeoniaOS/.github/scripts/hygiene_gate.py" ]; then \
		GATE="../../PaeoniaOS/.github/scripts/hygiene_gate.py"; \
	elif [ -f "../.github/scripts/hygiene_gate.py" ]; then \
		GATE="../.github/scripts/hygiene_gate.py"; \
	else \
		echo "error: PaeoniaOS/.github/scripts/hygiene_gate.py not found." >&2; \
		echo "hint: clone https://github.com/PaeoniaOS/.github and set PAEONIA_ORG_GITHUB_DIR=<dir>." >&2; \
		exit 1; \
	fi; \
	PYTHONDONTWRITEBYTECODE=1 python3 -O -B "$$GATE" --root . --profile default

host-tests:
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -Wno-unused-result $(WARN_EXTRA) -D_GNU_SOURCE -pthread \
		-I$(BENCH_DIR)/src $(BENCH_SRCS) $(BENCH_DIR)/tests/test_bench_suite.c \
		-lm -lpthread -o $(BUILD_DIR)/test_bench_suite
	$(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))/test_bench_suite

check: hygiene host-tests
	sh -n $(BENCH_DIR)/scripts/run_dijun_12topics_bughunt.sh

clean:
	python3 -c 'import pathlib, shutil; p = pathlib.Path("$(BUILD_DIR)"); shutil.rmtree(p) if p.exists() else None'
