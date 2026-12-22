REPO_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
TOOLCHAIN_DIR ?= $(REPO_ROOT)/.toolchain/aarch64--musl--stable-2024.05-1
CROSS_COMPILE ?= $(TOOLCHAIN_DIR)/bin/aarch64-buildroot-linux-musl-
READELF := $(CROSS_COMPILE)readelf

HOST_CC ?= gcc
HOST_CFLAGS := -O2 -Wall -Wextra -Werror -std=gnu11

TEST_BIN_DIR := $(REPO_ROOT)/tests/bin

.PHONY: all kmod tools test clean

all: kmod tools

kmod:
	$(MAKE) -C $(REPO_ROOT)/kmod

tools:
	$(MAKE) -C $(REPO_ROOT)/tools

$(TEST_BIN_DIR):
	mkdir -p $@

$(TEST_BIN_DIR)/test_fdt_patch: $(REPO_ROOT)/tests/test_fdt_patch.c $(REPO_ROOT)/tools/fdt_patch.c $(REPO_ROOT)/tools/fdt_patch.h | $(TEST_BIN_DIR)
	$(HOST_CC) $(HOST_CFLAGS) -I$(REPO_ROOT)/tools $(REPO_ROOT)/tests/test_fdt_patch.c $(REPO_ROOT)/tools/fdt_patch.c -o $@

$(TEST_BIN_DIR)/host-ramoops-dump: $(REPO_ROOT)/tools/ramoops-dump.c $(REPO_ROOT)/include/rd08_kexec_uapi.h | $(TEST_BIN_DIR)
	$(HOST_CC) $(HOST_CFLAGS) $(REPO_ROOT)/tools/ramoops-dump.c -o $@

$(TEST_BIN_DIR)/host-rd08-kexec-load: $(REPO_ROOT)/tools/rd08-kexec-load.c $(REPO_ROOT)/tools/fdt_patch.c $(REPO_ROOT)/tools/fdt_patch.h $(REPO_ROOT)/include/rd08_kexec_uapi.h | $(TEST_BIN_DIR)
	$(HOST_CC) $(HOST_CFLAGS) $(REPO_ROOT)/tools/rd08-kexec-load.c $(REPO_ROOT)/tools/fdt_patch.c -o $@

test: all $(TEST_BIN_DIR)/test_fdt_patch $(TEST_BIN_DIR)/host-ramoops-dump $(TEST_BIN_DIR)/host-rd08-kexec-load
	@echo "==> 1. Verifying .ko ELF64 ABI and relocation types..."
	python3 $(REPO_ROOT)/tests/verify_kmod_abi.py $(REPO_ROOT)/dist/abi_test.ko abi_test
	python3 $(REPO_ROOT)/tests/verify_kmod_abi.py $(REPO_ROOT)/dist/rd08_kexec.ko rd08_kexec
	@echo "==> 2. Verifying static AArch64 userspace binaries..."
	$(READELF) -h -l $(REPO_ROOT)/dist/rd08-kexec-load | grep -E 'Machine:.*AArch64|Type:.*EXEC|INTERP' || true
	! $(READELF) -l $(REPO_ROOT)/dist/rd08-kexec-load | grep -q 'INTERP'
	! $(READELF) -l $(REPO_ROOT)/dist/ramoops-dump | grep -q 'INTERP'
	@echo "==> 3. Running host FDT patcher unit tests..."
	$(TEST_BIN_DIR)/test_fdt_patch
	@echo "==> 4. Running host ramoops ring-buffer unit tests..."
	python3 $(REPO_ROOT)/tests/test_ramoops_dump.py $(TEST_BIN_DIR)/host-ramoops-dump
	@echo "==> 5. Running host rd08-kexec-load dry-run & safety-check tests..."
	python3 $(REPO_ROOT)/tests/test_kexec_dryrun.py $(TEST_BIN_DIR)/host-rd08-kexec-load
	@echo "==> 5b. Running stage-2 reserved-memory (--check-reserved) tests..."
	python3 $(REPO_ROOT)/tests/test_reserved_check.py $(TEST_BIN_DIR)/host-rd08-kexec-load
	@echo "==> 5c. Running ath12k board-2.bin / RD08 Wi-Fi board-data tests..."
	python3 $(REPO_ROOT)/tests/test_wifi_board_data.py
	@echo "==> 5c2. Running security-fix carry / version-gate tests..."
	python3 $(REPO_ROOT)/tests/test_security_fixes.py
	@echo "==> 5d. Running rd08_kexec.ko staging-state harness (qemu-aarch64)..."
	python3 $(REPO_ROOT)/tests/test_kmod_state.py $(CROSS_COMPILE)gcc
	@echo "==> 6. Running kexec-safe-boot.sh rollback & escape state-machine tests..."
	python3 $(REPO_ROOT)/tests/test_safe_boot.py $(REPO_ROOT)/scripts/kexec-safe-boot.sh
	@echo "==> 6b. Running seed-stock-config.sh full / partial-config tests..."
	python3 $(REPO_ROOT)/tests/test_seed_config.py $(REPO_ROOT)/scripts/seed-stock-config.sh
	@echo "==> 7. Running host/rd08-bringup.py offline CLI & bundle tests..."
	python3 $(REPO_ROOT)/tests/test_bringup_cli.py $(REPO_ROOT)/host/rd08-bringup.py
	@echo "==> 8. Checking POSIX / Bash shell syntax..."
	sh -n $(REPO_ROOT)/scripts/kexec-safe-boot.sh
	sh -n $(REPO_ROOT)/scripts/seed-stock-config.sh
	sh -n $(REPO_ROOT)/openwrt/files/lib/preinit/75_rd08_isolated_overlay
	sh -n $(REPO_ROOT)/openwrt/files/etc/init.d/rd08-healthcheck
	sh -n $(REPO_ROOT)/openwrt/files/usr/sbin/rd08-reboot-stock
	sh -n $(REPO_ROOT)/openwrt/files/etc/uci-defaults/99-rd08-network
	bash -n $(REPO_ROOT)/scripts/setup-toolchain.sh
	bash -n $(REPO_ROOT)/openwrt/scripts/apply-rd08-port.sh
	bash -n $(REPO_ROOT)/openwrt/scripts/build-local.sh
	@echo "==> ALL LOCAL CHECKS PASSED."

clean:
	$(MAKE) -C $(REPO_ROOT)/kmod clean
	$(MAKE) -C $(REPO_ROOT)/tools clean
	rm -rf $(TEST_BIN_DIR)
