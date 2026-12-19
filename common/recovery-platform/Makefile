# SPDX-License-Identifier: Apache-2.0
CC ?= clang
ifeq ($(strip $(PAEONIA_RECOVERY_DIR)),)
ifneq ($(strip $(UNIOHOS_RECOVERY_DIR)),)
PAEONIA_RECOVERY_DIR := $(UNIOHOS_RECOVERY_DIR)
else
PAEONIA_RECOVERY_DIR := ../../../../PaeoniaOS/recovery
endif
endif
BUILD_DIR ?= build_rec_platform

PLAT_SRCS := \
	--extra-src recovery/xring_block_devfs.c \
	--extra-src recovery/xring_kmod_loader.c \
	--extra-src recovery/xring_power_slot.c \
	--extra-src recovery/xring_drm_display.c \
	--extra-src recovery/xring_haptics.c \
	--extra-src recovery/xring_input_haptics.c \
	--extra-src recovery/xring_usb_rescue.c \
	--extra-src recovery/xring_log_export_glue.c \
	--extra-src recovery/xring_charger_adapter.c \
	--extra-src stage1-init/xring_stage1_router.c

PLAT_INCS := --extra-inc include --extra-inc recovery --extra-inc stage1-init

.PHONY: test test-sanitizers verify clean

test:
	python3 -B "$(PAEONIA_RECOVERY_DIR)/scripts/run_host_tests.py" --rec-root "$(PAEONIA_RECOVERY_DIR)" --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes normal $(PLAT_INCS) $(PLAT_SRCS) --test-src tests/test_recovery_suite.c

test-sanitizers:
	python3 -B "$(PAEONIA_RECOVERY_DIR)/scripts/run_host_tests.py" --rec-root "$(PAEONIA_RECOVERY_DIR)" --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes asan_ubsan tsan $(PLAT_INCS) $(PLAT_SRCS) --test-src tests/test_recovery_suite.c

verify:
	python3 -B "$(PAEONIA_RECOVERY_DIR)/scripts/run_host_tests.py" --rec-root "$(PAEONIA_RECOVERY_DIR)" --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes normal asan_ubsan tsan $(PLAT_INCS) $(PLAT_SRCS) --test-src tests/test_recovery_suite.c

clean:
	python3 -B -c 'import shutil, pathlib; p = pathlib.Path("$(BUILD_DIR)"); p.exists() and shutil.rmtree(p)'
