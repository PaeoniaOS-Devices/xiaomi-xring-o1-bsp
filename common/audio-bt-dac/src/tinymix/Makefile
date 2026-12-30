# SPDX-License-Identifier: Apache-2.0
# Standalone static zero-dependency ARM64 tinymix for dijun (b000029 Track-3).
# Runs on HarmonyOS musl shell, Sidecar Bionic chroot, OmniSU root, and Recovery.

NDK_BIN    ?= $(if $(ANDROID_NDK_HOME),$(ANDROID_NDK_HOME),/opt/android-ndk)/toolchains/llvm/prebuilt/linux-x86_64/bin
BIONIC_CC  ?= $(NDK_BIN)/aarch64-linux-android35-clang
LLVM_STRIP ?= $(NDK_BIN)/llvm-strip
BUILD_DIR  ?= build

CFLAGS := -std=c11 -O2 -Wall -Wextra -Werror -DNDEBUG -fno-ident -g0 \
	-mbranch-protection=standard -ffunction-sections -fdata-sections \
	-ffile-prefix-map=$(CURDIR)=/workspace/bsp/audio-bt-dac/src/tinymix

LDFLAGS := -static -Wl,--gc-sections -Wl,-z,max-page-size=4096 -Wl,--build-id=none

.PHONY: all clean

all: $(BUILD_DIR)/tinymix

$(BUILD_DIR)/tinymix.unstripped: tinymix.c
	@mkdir -p $(dir $@)
	$(BIONIC_CC) $(CFLAGS) $< $(LDFLAGS) -o $@

$(BUILD_DIR)/tinymix: $(BUILD_DIR)/tinymix.unstripped
	cp $< $@
	$(LLVM_STRIP) --strip-all $@
	chmod 0755 $@

clean:
	@python3 -c "import shutil; shutil.rmtree('$(BUILD_DIR)', ignore_errors=True)"
