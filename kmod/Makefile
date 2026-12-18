REPO_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
TOOLCHAIN_DIR ?= $(REPO_ROOT)/.toolchain/aarch64--musl--stable-2024.05-1
CROSS_COMPILE ?= $(TOOLCHAIN_DIR)/bin/aarch64-buildroot-linux-musl-

CC := $(CROSS_COMPILE)gcc
LD := $(CROSS_COMPILE)ld

BUILD_DIR := $(REPO_ROOT)/build/kmod
DIST_DIR  := $(REPO_ROOT)/dist

KMOD_CFLAGS := -ffreestanding -fno-stack-protector -fno-pic -fno-pie \
               -fno-asynchronous-unwind-tables -fno-unwind-tables \
               -fno-common -mgeneral-regs-only -mcmodel=large \
               -O2 -Wall -Wextra -Werror -std=gnu11
KMOD_ASFLAGS := -D__ASSEMBLY__ -fno-pic -fno-pie

.PHONY: all clean

all: $(DIST_DIR)/abi_test.ko $(DIST_DIR)/rd08_kexec.ko

$(BUILD_DIR) $(DIST_DIR):
	mkdir -p $@

$(BUILD_DIR)/abi_test.o: abi_test.c mi54_mod_abi.h ../include/rd08_kexec_uapi.h | $(BUILD_DIR)
	$(CC) $(KMOD_CFLAGS) -c $< -o $@

$(DIST_DIR)/abi_test.ko: $(BUILD_DIR)/abi_test.o | $(DIST_DIR)
	$(LD) -r $< -o $@

$(BUILD_DIR)/rd08_kexec.o: rd08_kexec.c mi54_mod_abi.h ../include/rd08_kexec_uapi.h | $(BUILD_DIR)
	$(CC) $(KMOD_CFLAGS) -c $< -o $@

$(BUILD_DIR)/arm64_trampoline.o: arm64_trampoline.S | $(BUILD_DIR)
	$(CC) $(KMOD_ASFLAGS) -c $< -o $@

$(DIST_DIR)/rd08_kexec.ko: $(BUILD_DIR)/rd08_kexec.o $(BUILD_DIR)/arm64_trampoline.o | $(DIST_DIR)
	$(LD) -r $^ -o $@

clean:
	rm -rf $(BUILD_DIR) $(DIST_DIR)/abi_test.ko $(DIST_DIR)/rd08_kexec.ko
