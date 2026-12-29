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

.PHONY: all check hygiene host-tests byof-tests clean

all: host-tests

hygiene:
	python3 scripts/check_hygiene.py

byof-tests:
	@if [ -d tools/byof/tests ]; then PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tools/byof/tests -v; else echo "byof-tests: tools/byof/tests absent, skipped"; fi

host-tests: byof-tests
	mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -Wno-unused-result $(WARN_EXTRA) -D_GNU_SOURCE -pthread \
		-I$(BENCH_DIR)/src $(BENCH_SRCS) $(BENCH_DIR)/tests/test_bench_suite.c \
		-lm -lpthread -o $(BUILD_DIR)/test_bench_suite
	./$(BUILD_DIR)/test_bench_suite

check: hygiene host-tests
	sh -n $(BENCH_DIR)/scripts/run_dijun_12topics_bughunt.sh

clean:
	python3 -c 'import pathlib, shutil; p = pathlib.Path("$(BUILD_DIR)"); shutil.rmtree(p) if p.exists() else None'
