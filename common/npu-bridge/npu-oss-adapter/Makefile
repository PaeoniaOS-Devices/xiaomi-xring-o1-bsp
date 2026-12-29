# SPDX-License-Identifier: Apache-2.0
# Makefile for bsp/npu-oss-adapter (U-3b2 reversible dual-backend NPU adapter)

CC       ?= clang
AR       ?= ar
STRIP    ?= llvm-strip
OUT_DIR  ?= build
XRING_NPU_NNRT_DIR ?=

BASE_CFLAGS := -std=c11 -O2 -fno-builtin-bcmp -Wall -Wextra -Werror -pthread -Iinclude
LIB_SRCS := src/dijun_npu_oss_backend.c src/dijun_npu_oss_xring_binding.c src/dijun_npu_dual_server.c src/dijun_npu_stock_proxy.c src/dijun_npu_ocm.c src/dijun_vdsp_pil.c
MAIN_SRC := src/dijun_npu_bridge_dual_main.c
TEST_SRC := tests/test_npu_oss_dual_adapter.c

ifneq ($(strip $(XRING_NPU_NNRT_DIR)),)
BASE_CFLAGS += -DDIJUN_NPU_WITH_XRING_NNRT=1 -I$(XRING_NPU_NNRT_DIR)/include
NNRT_SRCS := \
	$(XRING_NPU_NNRT_DIR)/src/xring_npu_nbg.c \
	$(XRING_NPU_NNRT_DIR)/src/xring_npu_vip_linker.c \
	$(XRING_NPU_NNRT_DIR)/src/xring_npu_runtime.c \
	$(XRING_NPU_NNRT_DIR)/src/xring_npu_nnrt.c \
	$(XRING_NPU_NNRT_DIR)/src/xring_npu_sandbox.c
else
NNRT_SRCS :=
endif

LIB_OBJS := $(patsubst %.c,$(OUT_DIR)/obj/%.o,$(LIB_SRCS)) $(patsubst $(XRING_NPU_NNRT_DIR)/%.c,$(OUT_DIR)/obj_nnrt/%.o,$(NNRT_SRCS))

.PHONY: all host test clean

all: host

host: $(OUT_DIR)/libdijun_npu_oss_backend.a $(OUT_DIR)/dijun_npu_bridge_dual

$(OUT_DIR)/obj/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(BASE_CFLAGS) -c $< -o $@

$(OUT_DIR)/obj_nnrt/%.o: $(XRING_NPU_NNRT_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(BASE_CFLAGS) -c $< -o $@

$(OUT_DIR)/libdijun_npu_oss_backend.a: $(LIB_OBJS)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(OUT_DIR)/dijun_npu_bridge_dual: $(MAIN_SRC) $(OUT_DIR)/libdijun_npu_oss_backend.a
	@mkdir -p $(dir $@)
	$(CC) $(BASE_CFLAGS) $(MAIN_SRC) $(OUT_DIR)/libdijun_npu_oss_backend.a -o $@

test: $(OUT_DIR)/test_npu_oss_dual_adapter $(OUT_DIR)/dijun_npu_bridge_dual
	$(OUT_DIR)/test_npu_oss_dual_adapter
	$(OUT_DIR)/dijun_npu_bridge_dual --selftest --mock --json
	DIJUN_HOST_DUAL_BIN=$(OUT_DIR)/dijun_npu_bridge_dual python3 -B tests/test_batch2b_scripts.py

$(OUT_DIR)/test_npu_oss_dual_adapter: $(TEST_SRC) $(OUT_DIR)/libdijun_npu_oss_backend.a
	@mkdir -p $(dir $@)
	$(CC) $(BASE_CFLAGS) $(TEST_SRC) $(OUT_DIR)/libdijun_npu_oss_backend.a -o $@

clean:
	python3 -c 'import shutil, pathlib; p = pathlib.Path("$(OUT_DIR)"); shutil.rmtree(p) if p.exists() else None'
