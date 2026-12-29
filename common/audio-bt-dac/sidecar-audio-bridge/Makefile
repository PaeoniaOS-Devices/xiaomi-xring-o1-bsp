# SPDX-License-Identifier: Apache-2.0
# Makefile for common/audio-bt-dac/sidecar-audio-bridge (dijun_sidecar_bridge ARM64 Bionic PIE & host objects)
#
# Retail default:     DIJUN_DEV_TAP=0 (zero tap symbols, zero strings, zero overhead)
# Engineering build:  make DIJUN_DEV_TAP=1 BIONIC_CC=... LLVM_STRIP=... dijun_sidecar_bridge

DIJUN_DEV_TAP  ?= 0
BIONIC_CC      ?= aarch64-linux-android35-clang
LLVM_STRIP     ?= llvm-strip
HOST_CC        ?= clang
BUILD_DIR      ?= build
ifeq ($(strip $(PAEONIA_CORE_DIR)),)
ifneq ($(strip $(UNIOHOS_CORE_DIR)),)
PAEONIA_CORE_DIR := $(UNIOHOS_CORE_DIR)
else
PAEONIA_CORE_DIR := ../../../../../PaeoniaOS/core
endif
endif

ifneq ($(DIJUN_DEV_TAP),0)
DEV_TAP_CFLAGS := -DDIJUN_DEV_TAP=1
else
DEV_TAP_CFLAGS := -DDIJUN_DEV_TAP=0
endif

BRIDGE_SRCS := \
	bridge_main.c \
	dijun_sidecar_bridge.c \
	xr_audio_backend.c \
	xr_spatial_dap_dap.c \
	xr_ozo_bridge.c \
	xr_usb_dac.c \
	xr_btaudio_offload.c \
	xr_btaudio_lhdcv5.c

BRIDGE_OBJS := $(patsubst %.c,$(BUILD_DIR)/arm64/%.o,$(BRIDGE_SRCS))

COMMON_CFLAGS := -std=c11 -O2 -Wall -Wextra -Werror -DNDEBUG -fno-ident -g0 \
	-Iinclude -I$(PAEONIA_CORE_DIR)/sidecar-runtime/include $(DEV_TAP_CFLAGS)

BIONIC_CFLAGS := $(COMMON_CFLAGS) \
	-mbranch-protection=standard -fno-emulated-tls -fPIE \
	-ffunction-sections -fdata-sections \
	-ffile-prefix-map=$(CURDIR)=/workspace/common/audio-bt-dac/sidecar-audio-bridge \
	-ffile-prefix-map=$(BUILD_DIR)=/build

BIONIC_LDFLAGS := -pie \
	-Wl,-z,max-page-size=4096 \
	-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti \
	-Wl,--gc-sections \
	-Wl,--build-id=none \
	-Wl,--dynamic-linker=/system/bin/linker64 \
	-ldl

HOST_CFLAGS := $(COMMON_CFLAGS) \
	-ffile-prefix-map=$(CURDIR)=/workspace/common/audio-bt-dac/sidecar-audio-bridge \
	-ffile-prefix-map=$(BUILD_DIR)=/build

.PHONY: all dijun_sidecar_bridge dijun_seaaudio_worker host-xr-audio-obj clean

all: dijun_sidecar_bridge dijun_seaaudio_worker

dijun_sidecar_bridge: $(BUILD_DIR)/dijun_sidecar_bridge

$(BUILD_DIR)/arm64/%.o: %.c
	@mkdir -p $(dir $@)
	$(BIONIC_CC) $(BIONIC_CFLAGS) -c $< -o $@

$(BUILD_DIR)/dijun_sidecar_bridge.unstripped: $(BRIDGE_OBJS)
	@mkdir -p $(dir $@)
	$(BIONIC_CC) $(BRIDGE_OBJS) $(BIONIC_LDFLAGS) -o $@

$(BUILD_DIR)/dijun_sidecar_bridge: $(BUILD_DIR)/dijun_sidecar_bridge.unstripped
	cp $< $@
	$(LLVM_STRIP) --strip-all $@
	chmod 0755 $@

dijun_seaaudio_worker: $(BUILD_DIR)/dijun_seaaudio_worker

$(BUILD_DIR)/dijun_seaaudio_worker.unstripped: dijun_seaaudio_worker.c
	@mkdir -p $(dir $@)
	$(BIONIC_CC) $(BIONIC_CFLAGS) $< $(BIONIC_LDFLAGS) -o $@

$(BUILD_DIR)/dijun_seaaudio_worker: $(BUILD_DIR)/dijun_seaaudio_worker.unstripped
	cp $< $@
	$(LLVM_STRIP) --strip-all $@
	chmod 0755 $@

host-xr-audio-obj: $(BUILD_DIR)/host/xr_audio_backend.o

$(BUILD_DIR)/host/xr_audio_backend.o: xr_audio_backend.c
	@mkdir -p $(dir $@)
	$(HOST_CC) $(HOST_CFLAGS) -c $< -o $@

clean:
	@python3 -c "import shutil; shutil.rmtree('$(BUILD_DIR)', ignore_errors=True)"
