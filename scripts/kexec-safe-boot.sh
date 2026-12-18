#!/bin/sh
# Failsafe kexec helper for Xiaomi BE6500 Pro (RD08) stock 5.4.213 -> Linux 6.18 OpenWrt.
# Runs on BusyBox ash on the stock firmware without touching bootloader or stock rootfs.
set -eu

BOOT_DIR="${BOOT_DIR:-/data/other/openwrt-boot}"
STATE_DIR="${STATE_DIR:-/data/other_vol/openwrt/state}"
TRIAL_FLAG="$STATE_DIR/kexec_trial"
AUTO_ENABLED_FLAG="$STATE_DIR/auto_boot_enabled"
AUTO_DISABLED_FLAG="$STATE_DIR/auto_boot_disabled"
LAST_BOOT_LOG="$STATE_DIR/last_boot.log"
WDT_SEC="${WDT_SEC:-30}"
GRACE_SEC="${GRACE_SEC:-20}"
GPIO_DEBUG_FILE="${GPIO_DEBUG_FILE:-/sys/kernel/debug/gpio}"

KERNEL_GZ="$BOOT_DIR/Image.gz"
KERNEL_RAW="/tmp/rd08-Image"
DTB_FILE="$BOOT_DIR/rd08.dtb"
INITRD_FILE="$BOOT_DIR/initrd.cpio.zst"
CMDLINE_DEFAULT="console=ttyMSM0,115200n8 earlycon loglevel=7 cma=0 rd08_isolated=1"

QUIESCED=0
SKIP_RMMOD=0
EXTRA_LOAD_ARGS=""

log() {
	local msg="[rd08-kexec] $*"
	echo "$msg"
	if [ -d "$STATE_DIR" ]; then
		echo "$msg" >> "$LAST_BOOT_LOG" 2>/dev/null || true
	fi
}

led_orange_slow_blink() {
	if [ -d /sys/class/leds/orange ]; then
		echo timer > /sys/class/leds/orange/trigger 2>/dev/null || true
		echo 600 > /sys/class/leds/orange/delay_on 2>/dev/null || true
		echo 600 > /sys/class/leds/orange/delay_off 2>/dev/null || true
	fi
	if [ -d /sys/class/leds/white ]; then
		echo 0 > /sys/class/leds/white/brightness 2>/dev/null || true
	fi
}

led_orange_fast_blink() {
	if [ -d /sys/class/leds/orange ]; then
		echo timer > /sys/class/leds/orange/trigger 2>/dev/null || true
		echo 150 > /sys/class/leds/orange/delay_on 2>/dev/null || true
		echo 150 > /sys/class/leds/orange/delay_off 2>/dev/null || true
	fi
	if [ -d /sys/class/leds/white ]; then
		echo 0 > /sys/class/leds/white/brightness 2>/dev/null || true
	fi
}

led_stock_white() {
	if [ -d /sys/class/leds/orange ]; then
		echo none > /sys/class/leds/orange/trigger 2>/dev/null || true
		echo 0 > /sys/class/leds/orange/brightness 2>/dev/null || true
	fi
	if [ -d /sys/class/leds/white ]; then
		echo 1 > /sys/class/leds/white/brightness 2>/dev/null || true
	fi
}

mesh_button_pressed() {
	[ -r "$GPIO_DEBUG_FILE" ] || return 1
	awk '$1 == "gpio16" && $4 == "low" {found=1} END {exit !found}' "$GPIO_DEBUG_FILE" 2>/dev/null
}

arm_procd_watchdog() {
	local eff_wdt="$WDT_SEC"
	if [ "$eff_wdt" -le 0 ] 2>/dev/null; then
		return 0
	fi
	if [ "$eff_wdt" -gt 30 ] 2>/dev/null; then
		eff_wdt=30
	fi
	if command -v ubus >/dev/null 2>&1; then
		ubus call system watchdog "{\"timeout\": $eff_wdt, \"frequency\": 5, \"magicclose\": false}" >/dev/null 2>&1 || true
	fi
}

on_exit_check() {
	local rc="$?"
	if [ "$QUIESCED" = "1" ]; then
		log "ERROR after quiesce (rc=$rc) -> forcing immediate reboot to stock MiWiFi"
		sync
		reboot -f
	fi
}

cmd_status() {
	echo "=== Boot Bundle ($BOOT_DIR) ==="
	ls -lh "$BOOT_DIR" 2>/dev/null || echo "(missing)"
	echo "=== Auto-Boot & Trial State ($STATE_DIR) ==="
	if [ -f "$AUTO_ENABLED_FLAG" ]; then
		echo "AUTO_ENABLED=PRESENT ($(cat "$AUTO_ENABLED_FLAG" 2>/dev/null || true))"
	else
		echo "AUTO_ENABLED=ABSENT"
	fi
	if [ -f "$AUTO_DISABLED_FLAG" ]; then
		echo "AUTO_DISABLED=PRESENT ($(cat "$AUTO_DISABLED_FLAG" 2>/dev/null || true))"
	else
		echo "AUTO_DISABLED=ABSENT"
	fi
	if [ -f "$TRIAL_FLAG" ]; then
		echo "TRIAL_FLAG=PRESENT ($(cat "$TRIAL_FLAG" 2>/dev/null || true))"
	else
		echo "TRIAL_FLAG=ABSENT"
	fi
	echo "=== Storage Space ==="
	df -h /data/other /data/other_vol 2>/dev/null || true
	echo "=== Loaded kexec module ==="
	lsmod 2>/dev/null | grep -E 'rd08_kexec|abi_test' || echo "(none)"
}

cmd_test_abi() {
	local ko="$BOOT_DIR/abi_test.ko"
	[ -f "$ko" ] || { echo "Missing $ko"; exit 1; }
	log "Loading $ko..."
	insmod "$ko"
	dmesg | tail -n 15
	rmmod abi_test
	log "ABI smoke test succeeded."
}

cmd_test_persist() {
	local dumper="$BOOT_DIR/ramoops-dump"
	local ko="$BOOT_DIR/rd08_kexec.ko"
	local loaded_here=0
	local rc_low=0
	local rc_trace=0
	local rc_ramoops=0

	[ -x "$dumper" ] || { echo "ERROR: missing $dumper" >&2; return 1; }
	[ -f "$ko" ] || { echo "ERROR: missing $ko" >&2; return 1; }

	if ! lsmod 2>/dev/null | grep -q '^rd08_kexec '; then
		insmod "$ko" || return 1
		loaded_here=1
	fi
	if [ ! -c /dev/rd08_kexec ]; then
		[ "$loaded_here" = "1" ] && rmmod rd08_kexec 2>/dev/null || true
		echo "ERROR: /dev/rd08_kexec missing after insmod" >&2
		return 1
	fi

	"$dumper" --kexec-dev /dev/rd08_kexec --addr 0x57f00000 --dump-trace || rc_low=$?
	if [ "$rc_low" -eq 0 ] || [ "$rc_low" -eq 3 ]; then
		"$dumper" --kexec-dev /dev/rd08_kexec --dump-trace || rc_trace=$?
	fi
	if { [ "$rc_low" -eq 0 ] || [ "$rc_low" -eq 3 ]; } && { [ "$rc_trace" -eq 0 ] || [ "$rc_trace" -eq 3 ]; }; then
		"$dumper" --kexec-dev /dev/rd08_kexec || rc_ramoops=$?
	fi

	if [ "$loaded_here" = "1" ]; then
		rmmod rd08_kexec 2>/dev/null || true
	fi

	if [ "$rc_low" -ne 0 ] && [ "$rc_low" -ne 3 ]; then
		echo "ERROR: kernel-assisted low trace (0x57f00000) readback failed (rc=$rc_low)" >&2
		return 1
	fi
	if [ "$rc_trace" -ne 0 ] && [ "$rc_trace" -ne 3 ]; then
		echo "ERROR: kernel-assisted trace (0x7e100000) readback failed (rc=$rc_trace)" >&2
		return 1
	fi
	if [ "$rc_ramoops" -ne 0 ] && [ "$rc_ramoops" -ne 3 ]; then
		echo "ERROR: kernel-assisted ramoops readback failed (rc=$rc_ramoops)" >&2
		return 1
	fi

	log "Kernel-assisted diagnostic RAM readback verified (0x57f00000 low trace + 0x7e000000 ramoops + 0x7e100000 trace via /dev/rd08_kexec; live RAM untouched)."
}

prepare_kernel_image() {
	if [ -f "$BOOT_DIR/Image" ]; then
		KERNEL_RAW="$BOOT_DIR/Image"
	elif [ -f "$KERNEL_GZ" ]; then
		log "Decompressing $KERNEL_GZ -> $KERNEL_RAW..."
		gzip -dc "$KERNEL_GZ" > "$KERNEL_RAW" || return 1
	else
		echo "ERROR: missing $BOOT_DIR/Image or $KERNEL_GZ" >&2
		return 1
	fi
	[ -f "$DTB_FILE" ] || { echo "ERROR: missing $DTB_FILE" >&2; return 1; }
}

cmd_dry_run() {
	prepare_kernel_image
	if [ -f "$INITRD_FILE" ]; then
		"$BOOT_DIR/rd08-kexec-load" --kernel "$KERNEL_RAW" --dtb "$DTB_FILE" \
			--initrd "$INITRD_FILE" --cmdline "$CMDLINE_DEFAULT" --dry-run
	else
		"$BOOT_DIR/rd08-kexec-load" --kernel "$KERNEL_RAW" --dtb "$DTB_FILE" \
			--cmdline "$CMDLINE_DEFAULT" --dry-run
	fi
	[ "$KERNEL_RAW" = "/tmp/rd08-Image" ] && rm -f "$KERNEL_RAW"
}

cmd_kmod_dry_run() {
	local loader="$BOOT_DIR/rd08-kexec-load"
	local ko="$BOOT_DIR/rd08_kexec.ko"
	local loaded_here=0

	[ -x "$loader" ] || { echo "ERROR: missing $loader" >&2; exit 1; }
	[ -f "$ko" ] || { echo "ERROR: missing $ko" >&2; exit 1; }
	prepare_kernel_image

	if ! lsmod | grep -q '^rd08_kexec '; then
		insmod "$ko"
		loaded_here=1
	fi

	if [ -f "$INITRD_FILE" ]; then
		"$loader" --kernel "$KERNEL_RAW" --dtb "$DTB_FILE" \
			--initrd "$INITRD_FILE" --cmdline "$CMDLINE_DEFAULT" --kmod-dry-run
	else
		"$loader" --kernel "$KERNEL_RAW" --dtb "$DTB_FILE" \
			--cmdline "$CMDLINE_DEFAULT" --kmod-dry-run
	fi

	dmesg | grep 'rd08_kexec' | tail -n 10 || true
	if [ "$loaded_here" = "1" ]; then
		rmmod rd08_kexec 2>/dev/null || true
	fi
	[ "$KERNEL_RAW" = "/tmp/rd08-Image" ] && rm -f "$KERNEL_RAW"
}

quiesce_stock_services() {
	log "Quiescing stock proxy, wifi, and NSS/PPE modules..."
	[ -x /etc/init.d/mi-singbox ] && /etc/init.d/mi-singbox stop 2>/dev/null || true
	[ -x /etc/init.d/docker ] && /etc/init.d/docker stop 2>/dev/null || true
	wifi down 2>/dev/null || true
	killall cnssdaemon 2>/dev/null || true
	sleep 1

	# Bring down network interfaces cleanly before module teardown
	for iface in br-lan br-miot eth0 eth1 wifi0 wifi1; do
		ip link set "$iface" down 2>/dev/null || true
	done

	if [ "$SKIP_RMMOD" = "1" ]; then
		log "Skipping NSS/Wi-Fi rmmod (--no-rmmod active)."
		return 0
	fi

	# Best-effort reverse-dependency module unload so DMA/Q6 engines stop cleanly
	for mod in \
		ecm_wifi_plugin ecm emesh_sp qca_nss_sfe \
		wifi_3_0 qca_ol qca_spectral umac qdf ath_pktlog ipq_cnss2 \
		qca_nss_ppe_bridge_mgr qca_nss_ppe_pppoe_mgr qca_nss_ppe_tun \
		qca_nss_ppe_tunipip6 qca_nss_ppe_vlan qca_nss_ppe_vp \
		qca_nss_ppe_gretap qca_nss_ppe_lag qca_nss_ppe_mapt \
		qca_nss_ppe_vxlanmgr qca_nss_ppe_rule qca_nss_ppe_ds \
		qca_nss_ppe qca_nss_dp qca_ssdk
	do
		rmmod "$mod" 2>/dev/null || true
	done
}

cmd_boot_once() {
	local loader="$BOOT_DIR/rd08-kexec-load"
	local ko="$BOOT_DIR/rd08_kexec.ko"

	SKIP_RMMOD=0
	EXTRA_LOAD_ARGS=""
	while [ "$#" -gt 0 ]; do
		case "$1" in
			--skip-dev-shutdown) EXTRA_LOAD_ARGS="$EXTRA_LOAD_ARGS --skip-dev-shutdown" ;;
			--skip-syscore)      EXTRA_LOAD_ARGS="$EXTRA_LOAD_ARGS --skip-syscore" ;;
			--no-rmmod)          SKIP_RMMOD=1 ;;
			*)
				echo "Unknown boot-once flag: $1" >&2
				return 2
				;;
		esac
		shift
	done

	if [ -d "$STATE_DIR" ] || mkdir -p "$STATE_DIR" 2>/dev/null; then
		echo "=== Stage-1 kexec attempt at $(date 2>/dev/null || date +%s) ===" > "$LAST_BOOT_LOG" 2>/dev/null || true
	fi

	# Phase 1: Non-destructive preflight checks BEFORE touching stock network/services
	[ -x "$loader" ] || { echo "ERROR: missing executable $loader" >&2; return 1; }
	[ -f "$ko" ] || { echo "ERROR: missing $ko" >&2; return 1; }
	prepare_kernel_image || return 1

	if [ -f "$INITRD_FILE" ]; then
		"$loader" --kernel "$KERNEL_RAW" --dtb "$DTB_FILE" \
			--initrd "$INITRD_FILE" --cmdline "$CMDLINE_DEFAULT" --dry-run || return 1
	else
		"$loader" --kernel "$KERNEL_RAW" --dtb "$DTB_FILE" \
			--cmdline "$CMDLINE_DEFAULT" --dry-run || return 1
	fi

	if ! lsmod | grep -q '^rd08_kexec '; then
		insmod "$ko" || return 1
	fi
	[ -c /dev/rd08_kexec ] || { echo "ERROR: /dev/rd08_kexec missing after insmod" >&2; return 1; }

	# Ensure trial latch is set so 6.18 60s netfail watchdog triggers clean rollback
	if [ ! -f "$TRIAL_FLAG" ] && [ -d "$STATE_DIR" ]; then
		echo "manual-trial $(date +%s)" > "$TRIAL_FLAG"
	fi

	# Phase 2: Preflight passed; set EXIT trap before quiesce, then quiesce, then arm watchdog right before kexec
	QUIESCED=1
	trap on_exit_check EXIT
	led_orange_fast_blink
	quiesce_stock_services
	arm_procd_watchdog

	log "Executing kexec (watchdog rollback=${WDT_SEC}s, opts='${EXTRA_LOAD_ARGS:-none}')..."
	sync
	if [ -f "$INITRD_FILE" ]; then
		# shellcheck disable=SC2086
		"$loader" --kernel "$KERNEL_RAW" --dtb "$DTB_FILE" \
			--initrd "$INITRD_FILE" --cmdline "$CMDLINE_DEFAULT" \
			--wdt-sec "$WDT_SEC" $EXTRA_LOAD_ARGS --exec >> "$LAST_BOOT_LOG" 2>&1 || return 1
	else
		# shellcheck disable=SC2086
		"$loader" --kernel "$KERNEL_RAW" --dtb "$DTB_FILE" \
			--cmdline "$CMDLINE_DEFAULT" --wdt-sec "$WDT_SEC" \
			$EXTRA_LOAD_ARGS --exec >> "$LAST_BOOT_LOG" 2>&1 || return 1
	fi

	# Should never return after RD08_KEXEC_IOC_EXEC
	sync
	reboot -f
}

cmd_auto_boot() {
	local elapsed=0

	mkdir -p "$STATE_DIR"

	if [ -f "$AUTO_DISABLED_FLAG" ] || [ ! -f "$AUTO_ENABLED_FLAG" ]; then
		log "Auto-boot skipped (disabled latch or opt-in flag absent); staying in stock MiWiFi."
		exit 0
	fi

	if [ -f "$TRIAL_FLAG" ]; then
		log "ROLLBACK DETECTED: previous kexec trial did not confirm health; disabling auto-boot and staying in stock MiWiFi."
		echo "rollback $(date +%s)" > "$AUTO_DISABLED_FLAG"
		rm -f "$TRIAL_FLAG"
		sync
		led_stock_white
		exit 0
	fi

	# Latch BEFORE the grace window so pulling power once during grace window (or 2nd power cycle overall) guarantees rollback
	echo "trial $(date +%s)" > "$TRIAL_FLAG"
	sync

	log "Auto-boot grace window (${GRACE_SEC}s): hold Mesh button or power-cycle now to stay in stock MiWiFi..."
	led_orange_slow_blink
	while [ "$elapsed" -lt "$GRACE_SEC" ]; do
		if mesh_button_pressed || [ -f "$AUTO_DISABLED_FLAG" ] || [ ! -f "$AUTO_ENABLED_FLAG" ]; then
			log "ABORTED during grace window (Mesh button or disable latch); disabling auto-boot and staying in stock MiWiFi."
			echo "abort $(date +%s)" > "$AUTO_DISABLED_FLAG"
			rm -f "$TRIAL_FLAG"
			sync
			led_stock_white
			exit 0
		fi
		sleep 1
		elapsed=$((elapsed + 1))
	done

	if ! cmd_boot_once; then
		if [ "$QUIESCED" = "0" ]; then
			log "Preflight failed before quiesce; disabling auto-boot and staying in stock MiWiFi."
			echo "preflight-fail $(date +%s)" > "$AUTO_DISABLED_FLAG"
			rm -f "$TRIAL_FLAG"
			sync
			led_stock_white
		fi
		return 1
	fi
}

cmd_enable_auto() {
	mkdir -p "$STATE_DIR"
	rm -f "$AUTO_DISABLED_FLAG" "$TRIAL_FLAG"
	echo "enabled $(date +%s)" > "$AUTO_ENABLED_FLAG"
	sync
	log "Enabled auto-boot on stock startup (opt-in active)."
}

cmd_disable_auto() {
	mkdir -p "$STATE_DIR"
	echo "manual-disable $(date +%s)" > "$AUTO_DISABLED_FLAG"
	rm -f "$AUTO_ENABLED_FLAG" "$TRIAL_FLAG"
	sync
	led_stock_white
	log "Disabled auto-boot and cleared trial latch."
}

cmd_dump_log() {
	local dumper="$BOOT_DIR/ramoops-dump"
	local ko="$BOOT_DIR/rd08_kexec.ko"
	local loaded_here=0

	if [ ! -c /dev/rd08_kexec ] && [ -f "$ko" ]; then
		if ! lsmod 2>/dev/null | grep -q '^rd08_kexec '; then
			insmod "$ko" 2>/dev/null && loaded_here=1 || true
		fi
	fi

	echo "================================================================"
	echo "1. KEXEC FLIGHT RECORDER (0x57f00000 primary / 0x7e100000 fallback)"
	echo "================================================================"
	if [ -x "$dumper" ]; then
		"$dumper" --addr 0x57f00000 --dump-trace || true
		"$dumper" --dump-trace || true
	else
		echo "(missing $dumper)"
	fi

	echo ""
	echo "================================================================"
	echo "2. STAGE-1 LAST BOOT LOG ($LAST_BOOT_LOG)"
	echo "================================================================"
	if [ -f "$LAST_BOOT_LOG" ]; then
		cat "$LAST_BOOT_LOG"
	else
		echo "(none)"
	fi

	echo ""
	echo "================================================================"
	echo "3. LINUX 6.18 RAMOOPS / PANIC / CONSOLE LOG (0x7e000000)"
	echo "================================================================"
	if [ -x "$dumper" ]; then
		"$dumper" || true
	else
		echo "(missing $dumper)"
	fi

	echo ""
	echo "================================================================"
	echo "4. LINUX 6.18 PREINIT & USERSPACE DIAG SNAPSHOTS ($STATE_DIR)"
	echo "================================================================"
	if [ -f "$STATE_DIR/last_618_preinit.log" ]; then
		cat "$STATE_DIR/last_618_preinit.log"
	else
		echo "(no last_618_preinit.log yet)"
	fi
	if [ -f "$STATE_DIR/last_618_diag.log" ]; then
		echo ""
		cat "$STATE_DIR/last_618_diag.log"
	else
		echo "(no last_618_diag.log yet)"
	fi

	if [ "$loaded_here" = "1" ]; then
		rmmod rd08_kexec 2>/dev/null || true
	fi
}

cmd_clear_trial() {
	rm -f "$TRIAL_FLAG"
	sync
	log "Cleared $TRIAL_FLAG"
}

subcmd="${1:-}"
[ "$#" -gt 0 ] && shift

case "$subcmd" in
	status)       cmd_status ;;
	test-abi)     cmd_test_abi ;;
	test-persist) cmd_test_persist ;;
	kmod-dry-run) cmd_kmod_dry_run ;;
	dry-run)      cmd_dry_run ;;
	boot-once)    cmd_boot_once "$@" ;;
	auto-boot)    cmd_auto_boot ;;
	enable-auto)  cmd_enable_auto ;;
	disable-auto) cmd_disable_auto ;;
	dump-log)     cmd_dump_log ;;
	clear-trial)  cmd_clear_trial ;;
	*)
		echo "Usage: $0 {status|test-abi|test-persist|kmod-dry-run|dry-run|boot-once|auto-boot|enable-auto|disable-auto|dump-log|clear-trial}"
		exit 2
		;;
esac
