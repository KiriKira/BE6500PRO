REPO_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
TOOLCHAIN_DIR ?= $(REPO_ROOT)/.toolchain/aarch64--musl--stable-2024.05-1
CROSS_COMPILE ?= $(TOOLCHAIN_DIR)/bin/aarch64-buildroot-linux-musl-

CC := $(CROSS_COMPILE)gcc
CFLAGS := -O2 -Wall -Wextra -Werror -std=gnu11 -static

DIST_DIR := $(REPO_ROOT)/dist

.PHONY: all clean

all: $(DIST_DIR)/rd08-kexec-load $(DIST_DIR)/ramoops-dump

$(DIST_DIR):
	mkdir -p $@

$(DIST_DIR)/rd08-kexec-load: rd08-kexec-load.c fdt_patch.c fdt_patch.h ../include/rd08_kexec_uapi.h | $(DIST_DIR)
	$(CC) $(CFLAGS) rd08-kexec-load.c fdt_patch.c -o $@

$(DIST_DIR)/ramoops-dump: ramoops-dump.c ../include/rd08_kexec_uapi.h | $(DIST_DIR)
	$(CC) $(CFLAGS) ramoops-dump.c -o $@

clean:
	rm -f $(DIST_DIR)/rd08-kexec-load $(DIST_DIR)/ramoops-dump
