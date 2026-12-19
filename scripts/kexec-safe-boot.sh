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
LAST_TRACE_PA_FILE="$STATE_DIR/last_trace_pa"
FIXED_TRACE_PA="0x57f00000"	# RD08_TRACE_LOW_PHYS_ADDR
WDT_CANARY_FLAG="$STATE_DIR/wdt_canary"
WDT_CANARY_META="$STATE_DIR/wdt_canary.meta"
KEXEC_DEV="${KEXEC_DEV:-/dev/rd08_kexec}"
WDT_SEC="${WDT_SEC:-30}"
GRACE_SEC="${GRACE_SEC:-20}"
# Userspace dead-man: if the script wedges (a quiesce command sleeps, or we are
# signalled) the HW WDT can still be kept alive by the stock kernel's watchdog
# worker. This independent process forces a reboot-to-stock regardless.
DEADMAN_SEC="${DEADMAN_SEC:-45}"
DEADMAN_PID=""
DEADMAN_T0=""
GPIO_DEBUG_FILE="${GPIO_DEBUG_FILE:-/sys/kernel/debug/gpio}"

KERNEL_GZ="$BOOT_DIR/Image.gz"
KERNEL_RAW="/tmp/rd08-Image"
DTB_FILE="$BOOT_DIR/rd08.dtb"
INITRD_FILE="$BOOT_DIR/initrd.cpio.zst"
# panic=5           : auto-reboot (->stock) 5s after any 6.18 panic instead of hanging
# oops=panic        : turn an oops into a panic so it also rolls back
# pstore.compress=none: keep ramoops panic records readable by ramoops-dump (6.18 defaults to deflate)
# watchdog.open_timeout=120: the stock HW WDT is found running; without a userspace
#                     owner the kernel pets it forever. Bound that to 120s so a
#                     preinit/procd stall still rolls back instead of hanging.
CMDLINE_DEFAULT="console=ttyMSM0,115200n8 earlycon loglevel=7 cma=0 rd08_isolated=1 panic=5 oops=panic pstore.compress=none watchdog.open_timeout=120"

QUIESCED=0
SKIP_RMMOD=0
EXTRA_LOAD_ARGS=""

uptime_s() {
	cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0
}

log() {
	# Uptime stamps make the quiesce/EXEC timing (vs the dead-man budget)
	# measurable from last_boot.log after a rollback.
	local msg="[rd08-kexec +$(uptime_s)s] $*"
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
		log "ERROR/signal after quiesce (rc=$rc) -> forcing immediate reboot to stock MiWiFi"
		sync
		reboot -f
		# If reboot -f itself is blocked, fall through to the hardest hammer.
		echo b > /proc/sysrq-trigger 2>/dev/null || true
	fi
}

# Independent reboot-to-stock timer, detached via setsid so it survives even if
# this shell is killed (-9) or wedged. Covers the window where a quiesce step
# sleeps and the stock kernel keeps petting the HW WDT (the Trial #2 class of
# hang). A successful kexec tears down this whole kernel, so the timer vanishes.
# The dead-man fires only when something already wedged, so it must not block
# on the thing that wedged: sync runs in the background with a 5 s budget (a
# UBIFS/flash stall leaves it in D state forever), then sysrq-b restarts
# without device_shutdown(). `reboot -f -n` is the fallback; plain
# `reboot -f` would sync() again (BusyBox skips that only with -n).
start_deadman() {
	[ "$DEADMAN_SEC" -gt 0 ] 2>/dev/null || return 0
	if command -v setsid >/dev/null 2>&1; then
		setsid sh -c "sleep $DEADMAN_SEC; sync & sleep 5; echo b > /proc/sysrq-trigger 2>/dev/null; sleep 2; reboot -f -n" </dev/null >/dev/null 2>&1 &
	else
		( sleep "$DEADMAN_SEC"; sync & sleep 5; echo b > /proc/sysrq-trigger 2>/dev/null; sleep 2; reboot -f -n ) </dev/null >/dev/null 2>&1 &
	fi
	DEADMAN_PID="$!"
	DEADMAN_T0="$(uptime_s)"
	log "Armed userspace dead-man (${DEADMAN_SEC}s, pid=$DEADMAN_PID) -> reboot to stock if script wedges."
}

deadman_report() {
	local what="$1" used
	[ -n "$DEADMAN_T0" ] || return 0
	used="$(awk -v a="$DEADMAN_T0" -v b="$(uptime_s)" 'BEGIN { printf "%d", b - a }')"
	log "$what: ${used}s of the ${DEADMAN_SEC}s dead-man budget used"
	if [ "$((DEADMAN_SEC - used))" -lt 15 ] 2>/dev/null; then
		log "WARNING: <15s left before the dead-man forces a reboot to stock; if this path is healthy, raise DEADMAN_SEC"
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
	if [ -f "$WDT_CANARY_FLAG" ]; then
		echo "WDT_CANARY=PENDING ($(head -n 1 "$WDT_CANARY_FLAG" 2>/dev/null || true)) -> run wdt-canary-result"
	elif [ -f "$WDT_CANARY_FLAG.done" ]; then
		echo "WDT_CANARY=DONE ($(tail -n 1 "$WDT_CANARY_FLAG.done" 2>/dev/null || true))"
	else
		echo "WDT_CANARY=NEVER-RUN (run wdt-canary before the first boot-once)"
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

	dmesg | grep 'rd08_kexec' | tail -n 16 || true
	if [ "$loaded_here" = "1" ]; then
		rmmod rd08_kexec 2>/dev/null || true
	fi
	[ "$KERNEL_RAW" = "/tmp/rd08-Image" ] && rm -f "$KERNEL_RAW"
}

current_boot_id() {
	cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown
}

# WDT bite canary: wedge stock the way EXEC leaves it after `msr daifset`
# (IRQs masked, CPU0 only, nobody petting) and let the KPSS WDT bite. PASS =
# the board resets and STOCK boots by itself. FAIL = it never comes back (stuck
# in Qualcomm download/crashdump mode -> power-cycle) or no bite at all. The
# rollback design depends on PASS, so run this before the first boot-once.
cmd_wdt_canary() {
	local sec="${1:-10}"
	local loader="$BOOT_DIR/rd08-kexec-load"
	local ko="$BOOT_DIR/rd08_kexec.ko"
	local loaded_here=0 rc=0 knob saved_knobs="" orig_val

	case "$sec" in
		''|*[!0-9]*) echo "ERROR: bite seconds must be a number (5..30)" >&2; return 2 ;;
	esac
	[ -x "$loader" ] || { echo "ERROR: missing $loader" >&2; return 1; }
	[ -f "$ko" ] || { echo "ERROR: missing $ko" >&2; return 1; }
	if [ -f "$AUTO_ENABLED_FLAG" ]; then
		echo "ERROR: auto-boot is enabled; run 'disable-auto' first so the post-reset boot stays in stock" >&2
		return 1
	fi
	mkdir -p "$STATE_DIR"
	if ! lsmod 2>/dev/null | grep -q '^rd08_kexec '; then
		insmod "$ko" || return 1
		loaded_here=1
	fi
	if [ ! -c "$KEXEC_DEV" ]; then
		[ "$loaded_here" = "1" ] && rmmod rd08_kexec 2>/dev/null || true
		echo "ERROR: $KEXEC_DEV missing after insmod" >&2
		return 1
	fi

	# A no-bite timeout keeps IRQs masked for bite+10s. Save & silence any
	# stock lockup-panic sysctls so a no-bite stall doesn't panic-reboot.
	for knob in softlockup_panic hung_task_panic panic_on_rcu_stall; do
		if [ -w "/proc/sys/kernel/$knob" ]; then
			orig_val="$(cat "/proc/sys/kernel/$knob" 2>/dev/null || true)"
			[ -n "$orig_val" ] && saved_knobs="$saved_knobs ${knob}=${orig_val}"
			echo 0 > "/proc/sys/kernel/$knob" 2>/dev/null || true
		fi
	done

	rm -f "$WDT_CANARY_META"
	echo "armed $(date +%s) boot_id=$(current_boot_id) bite=${sec}s" > "$WDT_CANARY_FLAG"
	sync
	log "WDT canary: allocating owned trace page, masking IRQs on CPU0, and letting KPSS WDT bite in ${sec}s."
	log "  PASS: warm reset into STOCK with the canary stamp surviving (fixed low page and/or owned page) -> run: $0 wdt-canary-result"
	log "  FAIL/INCONCLUSIVE: hangs (download mode -> power-cycle) or trace lost -> do NOT boot-once"
	sync
	"$loader" --wdt-canary "$sec" --canary-file "$WDT_CANARY_META" || rc=$?

	# Only reached when no reset happened: restore sysctls and unload module if we loaded it.
	for kv in $saved_knobs; do
		knob="${kv%%=*}"
		orig_val="${kv#*=}"
		[ -w "/proc/sys/kernel/$knob" ] && echo "$orig_val" > "/proc/sys/kernel/$knob" 2>/dev/null || true
	done
	if [ "$rc" -eq 4 ]; then
		echo "returned-no-bite rc=$rc $(date +%s)" >> "$WDT_CANARY_FLAG"
		log "WDT canary FAILED: WDT was armed but no bite arrived (rc=$rc)."
	else
		echo "returned-pre-arm rc=$rc $(date +%s)" >> "$WDT_CANARY_FLAG"
		log "WDT canary ERROR: aborted before arming WDT (rc=$rc)."
	fi
	sync
	dmesg | grep 'rd08_kexec' | tail -n 5 || true
	[ "$loaded_here" = "1" ] && rmmod rd08_kexec 2>/dev/null || true
	return 1
}

# canary_stamp_ok <ramoops-dump --dump-trace output> <meta stamp> <armed ts>:
# true if the record is a WDT_CANARY whose stamp is this canary's.
canary_stamp_ok() {
	local out="$1" stamp="$2" armed="$3" ts
	echo "$out" | grep -q 'WDT_CANARY' || return 1
	ts="$(echo "$out" | sed -n 's/.*canary_ts *: *\([0-9][0-9]*\).*/\1/p' | head -n 1)"
	[ -n "$ts" ] || return 1
	if [ -n "$stamp" ]; then
		[ "$ts" = "$stamp" ]
	else
		[ -n "$armed" ] && [ "$ts" -ge "$armed" ] 2>/dev/null && [ "$((ts - armed))" -le 120 ]
	fi
}

cmd_wdt_canary_result() {
	local dumper="$BOOT_DIR/ramoops-dump"
	local ko="$BOOT_DIR/rd08_kexec.ko"
	local loaded_here=0 out_fixed="" out_owned="" armed_boot="" armed_ts="" meta_pa="" meta_stamp="" verdict="" now_boot
	local fixed_ok=no owned_ok=no

	if [ ! -f "$WDT_CANARY_FLAG" ]; then
		echo "No pending WDT canary ($WDT_CANARY_FLAG missing)." >&2
		return 1
	fi
	cat "$WDT_CANARY_FLAG"
	[ -f "$WDT_CANARY_META" ] && cat "$WDT_CANARY_META"
	if grep -q '^returned-pre-arm' "$WDT_CANARY_FLAG"; then
		echo "RESULT: ERROR (not armed) - loader aborted before arming the KPSS WDT; fix setup error and retry."
		mv "$WDT_CANARY_FLAG" "$WDT_CANARY_FLAG.done" 2>/dev/null || true
		echo "result ERROR-not-armed $(date +%s)" >> "$WDT_CANARY_FLAG.done" 2>/dev/null || true
		rm -f "$WDT_CANARY_META"
		return 1
	fi
	if grep -q '^returned' "$WDT_CANARY_FLAG"; then
		echo "RESULT: FAIL - no WDT bite (the loader returned after timeout). The HW WDT rollback net is NOT effective."
		mv "$WDT_CANARY_FLAG" "$WDT_CANARY_FLAG.done" 2>/dev/null || true
		echo "result FAIL-no-bite $(date +%s)" >> "$WDT_CANARY_FLAG.done" 2>/dev/null || true
		rm -f "$WDT_CANARY_META"
		return 1
	fi
	armed_boot="$(sed -n 's/.*boot_id=\([^ ]*\).*/\1/p' "$WDT_CANARY_FLAG" | head -n 1)"
	armed_ts="$(awk 'NR==1 {print $2}' "$WDT_CANARY_FLAG")"
	now_boot="$(current_boot_id)"
	if [ "$armed_boot" = "$now_boot" ]; then
		echo "RESULT: PENDING - still the boot that armed the canary (no reset yet)."
		return 1
	fi

	if [ -f "$WDT_CANARY_META" ]; then
		meta_pa="$(sed -n 's/.*trace_pa=\(0x[0-9a-fA-F][0-9a-fA-F]*\).*/\1/p' "$WDT_CANARY_META" | head -n 1)"
		meta_stamp="$(sed -n 's/.*stamp=\([0-9][0-9]*\).*/\1/p' "$WDT_CANARY_META" | head -n 1)"
	fi

	# The module stamps two copies: the fixed low page (what EXEC's final
	# stages and the trampoline record into, so its survival is what matters)
	# and the owned page it allocated (arbitrary PA).
	if [ -x "$dumper" ] && [ -f "$ko" ]; then
		if ! lsmod 2>/dev/null | grep -q '^rd08_kexec '; then
			insmod "$ko" 2>/dev/null && loaded_here=1 || true
		fi
		out_fixed="$("$dumper" --kexec-dev "$KEXEC_DEV" --addr "$FIXED_TRACE_PA" --dump-trace 2>&1)" || true
		echo "--- fixed low page $FIXED_TRACE_PA ---"
		echo "$out_fixed"
		if [ -n "$meta_pa" ]; then
			out_owned="$("$dumper" --kexec-dev "$KEXEC_DEV" --addr "$meta_pa" --dump-trace 2>&1)" || true
			echo "--- owned page $meta_pa ---"
			echo "$out_owned"
		fi
		[ "$loaded_here" = "1" ] && rmmod rd08_kexec 2>/dev/null || true
	fi
	canary_stamp_ok "$out_fixed" "$meta_stamp" "$armed_ts" && fixed_ok=yes
	[ -n "$meta_pa" ] && canary_stamp_ok "$out_owned" "$meta_stamp" "$armed_ts" && owned_ok=yes

	echo "CHECK: rebooted=yes (boot_id changed)"
	if [ "$fixed_ok" = "yes" ] || [ "$owned_ok" = "yes" ]; then
		verdict="PASS-warm-reset"
		echo "CHECK: ram_preserved=yes fixed($FIXED_TRACE_PA)=$fixed_ok owned(${meta_pa:-none})=$owned_ok stamp=${meta_stamp:-unknown}"
		if [ "$fixed_ok" != "yes" ]; then
			echo "WARNING: only the owned page kept the stamp; the fixed low page that EXEC's final stages and the"
			echo "         trampoline record into did not survive this stock boot, so a real EXEC hang may leave only"
			echo "         the owned page's record (stages up to BRANCH_TRAMP)."
		fi
		echo "CHECK: wdt_bite_confirmed=warm-reset-after-arm (stock 5.4 exposes no hardware reset-reason register)"
		echo "RESULT: PASS (warm reset confirmed) - board warm-reset back into stock ($(uname -r)) AFTER IRQs masked & WDT armed."
		mv "$WDT_CANARY_FLAG" "$WDT_CANARY_FLAG.done" 2>/dev/null || true
		echo "result $verdict $(date +%s)" >> "$WDT_CANARY_FLAG.done" 2>/dev/null || true
		rm -f "$WDT_CANARY_META"
		sync
		return 0
	fi

	verdict="INCONCLUSIVE"
	echo "CHECK: ram_preserved=no (neither the fixed page $FIXED_TRACE_PA nor the owned page ${meta_pa:-unknown} kept a matching WDT_CANARY stamp)"
	echo "CHECK: wdt_bite_confirmed=no (cannot distinguish a WDT bite from a manual cold power-cycle or unrelated reset)"
	echo "RESULT: INCONCLUSIVE - board rebooted into stock ($(uname -r)), but no post-arm warm-reset proof survived."
	echo "        Do NOT treat this as a safety endorsement for boot-once."
	mv "$WDT_CANARY_FLAG" "$WDT_CANARY_FLAG.done" 2>/dev/null || true
	echo "result $verdict $(date +%s)" >> "$WDT_CANARY_FLAG.done" 2>/dev/null || true
	rm -f "$WDT_CANARY_META"
	sync
	return 2
}

rmmod_list() {
	local mod
	for mod in "$@"; do
		if lsmod 2>/dev/null | grep -q "^$mod "; then
			if rmmod "$mod" 2>/dev/null; then
				log "rmmod $mod: ok"
			else
				log "rmmod $mod: FAILED (still resident)"
			fi
		fi
	done
}

quiesce_stock_services() {
	log "Quiescing stock proxy, wifi, and NSS/PPE modules..."
	[ -x /etc/init.d/mi-singbox ] && /etc/init.d/mi-singbox stop 2>/dev/null || true
	[ -x /etc/init.d/docker ] && /etc/init.d/docker stop 2>/dev/null || true
	wifi down 2>/dev/null || true
	killall cnssdaemon 2>/dev/null || true
	sleep 1

	# Send PPPoE PADT so the ISP tears the session down now, instead of the
	# 6.18 side having to time out a stale session on first dial.
	ifdown wan 2>/dev/null || true

	# Bring down network interfaces cleanly before module teardown
	for iface in br-lan br-miot eth0 eth1 wifi0 wifi1; do
		ip link set "$iface" down 2>/dev/null || true
	done

	# Order matters (verified against live stock 5.4.213 lsmod dependency graph,
	# docs/REVIEW2_FOLLOWUP_EVIDENCE.md §4). Unload Wi-Fi leaf holders FIRST
	# (monitor, smart_antenna, telemetry_agent, ath_pktlog hold wifi_3_0/qca_ol/
	# umac/qdf) so host drivers shut firmware down cleanly before remoteproc stop.
	if [ "$SKIP_RMMOD" = "1" ]; then
		log "Skipping NSS/Wi-Fi rmmod (--no-rmmod active)."
	else
		rmmod_list ecm_wifi_plugin ecm emesh_sp qca_mcs qca_nss_sfe \
			monitor smart_antenna telemetry_agent ath_pktlog \
			wifi_3_0 qca_ol qca_spectral umac qdf ipq_cnss2
	fi

	# Quiesce the QCN9224 PCIe radio (0001:01:00.0, 0x17cb:0x1109, class 0x028000,
	# driver cnss_pci). Stock firmware has no `lspci`, so enumerate sysfs directly,
	# unbind the PCI driver if still bound, then remove the endpoint so it cannot
	# DMA into soon-to-be-reused RAM. 6.18 re-enumerates and PERST-resets it.
	for dev in /sys/bus/pci/devices/*; do
		[ -d "$dev" ] || continue
		dev_id="$(basename "$dev")"
		dev_ven="$(cat "$dev/vendor" 2>/dev/null || echo '?')"
		dev_pid="$(cat "$dev/device" 2>/dev/null || echo '?')"
		dev_cls="$(cat "$dev/class" 2>/dev/null || echo '?')"
		log "PCIe device $dev_id vendor=$dev_ven device=$dev_pid class=$dev_cls"
		case "$dev_cls|$dev_ven:$dev_pid" in
			0x0280*|*"|0x17cb:0x1109")
				if [ -e "$dev/driver/unbind" ]; then
					log "unbinding PCIe wifi endpoint $dev_id"
					echo "$dev_id" > "$dev/driver/unbind" 2>/dev/null || true
				fi
				if [ -e "$dev/remove" ]; then
					log "removing PCIe wifi endpoint $dev_id"
					echo 1 > "$dev/remove" 2>/dev/null || true
				fi
				;;
		esac
	done

	# Then stop whatever remoteproc is still running so the TEE puts it back
	# OFFLINE and 6.18's ath12k PAS-loads from a known state: user PDs first,
	# then the PCIe radio, the root Q6 PD LAST (a user PD must not outlive it).
	# Stock names (docs/REVIEW_FIXES.md): 4ab000.remoteproc_pd1 (user PD),
	# QCN9224_PCI1 (pci), d100000.remoteproc (root Q6).
	for pass in userpd pci root; do
		for rp in /sys/class/remoteproc/remoteproc*; do
			[ -e "$rp/state" ] || continue
			rp_name="$(cat "$rp/name" 2>/dev/null || echo '?')"
			case "$rp_name" in
				*_pd[0-9]*|*pd[0-9]) rp_class=userpd ;;
				*PCI*|*pci*|*QCN*|*qcn*) rp_class=pci ;;
				*) rp_class=root ;;
			esac
			[ "$rp_class" = "$pass" ] || continue
			rp_state="$(cat "$rp/state" 2>/dev/null || echo '?')"
			[ "$rp_state" = "offline" ] && continue
			log "remoteproc $(basename "$rp") name=$rp_name class=$rp_class state=$rp_state -> stop"
			echo stop > "$rp/state" 2>/dev/null || true
		done
	done
	sleep 1

	if [ "$SKIP_RMMOD" != "1" ]; then
		# NSS/PPE data plane last, strict leaf-first topological order from live
		# lsmod: bridge_mgr/lag -> vlan; tunipip6/gretap/mapt/vxlanmgr -> tun;
		# ds -> vp -> dp -> ppe -> ssdk.
		rmmod_list qca_nss_ppe_bridge_mgr qca_nss_ppe_lag qca_nss_ppe_vlan \
			qca_nss_ppe_pppoe_mgr qca_nss_ppe_tunipip6 qca_nss_ppe_gretap \
			qca_nss_ppe_mapt qca_nss_ppe_vxlanmgr qca_nss_ppe_tun \
			qca_nss_ppe_ds qca_nss_ppe_vp qca_nss_ppe_rule \
			qca_nss_eip qca_nss_macsec qca_nss_dp qca_nss_ppe qca_ssdk
	fi
	log "lsmod after quiesce: $(lsmod 2>/dev/null | awk 'NR>1{print $1}' | tr '\n' ' ')"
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
		rm -f "$LAST_TRACE_PA_FILE"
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

	# Verify the stage-2 DTB still reserves every stock firmware/TZ no-map region
	# (TEE survives kexec; an unreserved region = fault/corruption on 6.18).
	"$loader" --kernel "$KERNEL_RAW" --dtb "$DTB_FILE" \
		--cmdline "$CMDLINE_DEFAULT" --check-reserved || return 1

	if ! lsmod | grep -q '^rd08_kexec '; then
		insmod "$ko" || return 1
	fi
	[ -c /dev/rd08_kexec ] || { echo "ERROR: /dev/rd08_kexec missing after insmod" >&2; return 1; }

	# Ensure trial latch is set so 6.18 60s netfail watchdog triggers clean rollback
	if [ ! -f "$TRIAL_FLAG" ] && [ -d "$STATE_DIR" ]; then
		echo "manual-trial $(date +%s)" > "$TRIAL_FLAG"
	fi

	# Phase 2: Preflight passed; arm traps + userspace dead-man BEFORE quiesce,
	# then quiesce, then arm watchdog right before kexec. Trap signals too, not
	# just EXIT, so a HUP/TERM during quiesce still rolls back to stock.
	QUIESCED=1
	trap on_exit_check EXIT HUP INT TERM PIPE
	start_deadman
	led_orange_fast_blink
	quiesce_stock_services
	deadman_report "quiesce done"
	arm_procd_watchdog

	# Flush the shared UBIFS before the jump so a warm WDT reset leaves minimal
	# dirty state for stock 5.4. We deliberately do NOT remount the volume
	# read-only: the flight log ($LAST_BOOT_LOG) must stay writable through the
	# EXEC ioctl so a hang is still captured. UBIFS is power-cut tolerant, so a
	# post-sync warm reset is safe to re-mount under stock.
	sync

	deadman_report "about to EXEC"
	log "Executing kexec (watchdog rollback=${WDT_SEC}s, deadman=${DEADMAN_SEC}s, opts='${EXTRA_LOAD_ARGS:-none}')..."
	sync
	if [ -f "$INITRD_FILE" ]; then
		# shellcheck disable=SC2086
		"$loader" --kernel "$KERNEL_RAW" --dtb "$DTB_FILE" \
			--initrd "$INITRD_FILE" --cmdline "$CMDLINE_DEFAULT" \
			--wdt-sec "$WDT_SEC" --trace-pa-file "$LAST_TRACE_PA_FILE" \
			$EXTRA_LOAD_ARGS --exec >> "$LAST_BOOT_LOG" 2>&1 || return 1
	else
		# shellcheck disable=SC2086
		"$loader" --kernel "$KERNEL_RAW" --dtb "$DTB_FILE" \
			--cmdline "$CMDLINE_DEFAULT" --wdt-sec "$WDT_SEC" \
			--trace-pa-file "$LAST_TRACE_PA_FILE" \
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
	local loaded_here=0 saved_trace_pa="" fixed_out="" fixed_sess=""

	if [ ! -c /dev/rd08_kexec ] && [ -f "$ko" ]; then
		if ! lsmod 2>/dev/null | grep -q '^rd08_kexec '; then
			insmod "$ko" 2>/dev/null && loaded_here=1 || true
		fi
	fi

	echo "================================================================"
	echo "1. KEXEC FLIGHT RECORDER (fixed $FIXED_TRACE_PA / owned last_trace_pa / 0x7e100000 legacy)"
	echo "================================================================"
	if [ -x "$dumper" ]; then
		saved_trace_pa=""
		if [ -f "$LAST_TRACE_PA_FILE" ]; then
			saved_trace_pa="$(head -n 1 "$LAST_TRACE_PA_FILE" 2>/dev/null | tr -d ' \r\n')"
		fi
		# Final EXEC stages (after device/syscore shutdown) and the trampoline
		# record into the fixed low page; its session id is the owned PA.
		echo "--- fixed low page $FIXED_TRACE_PA (final EXEC + trampoline stages) ---"
		fixed_out="$("$dumper" --kexec-dev "$KEXEC_DEV" --addr "$FIXED_TRACE_PA" --dump-trace 2>&1)" || true
		echo "$fixed_out"
		fixed_sess="$(echo "$fixed_out" | sed -n 's/.*session *: *\(0x[0-9a-fA-F]*\).*/\1/p' | head -n 1)"
		if [ -n "$fixed_sess" ] && [ -n "$saved_trace_pa" ]; then
			if [ "$fixed_sess" = "$saved_trace_pa" ]; then
				echo "session: matches last_trace_pa ($saved_trace_pa): record is consistent with the last EXEC attempt"
			else
				echo "session: $fixed_sess != last_trace_pa $saved_trace_pa: STALE record from an older attempt"
			fi
		fi
		if [ -n "$saved_trace_pa" ]; then
			echo "--- owned page $saved_trace_pa (EXEC stages up to BRANCH_TRAMP) ---"
			"$dumper" --kexec-dev "$KEXEC_DEV" --addr "$saved_trace_pa" --dump-trace || true
		fi
		echo "--- legacy page 0x7e100000 ---"
		"$dumper" --kexec-dev "$KEXEC_DEV" --dump-trace || true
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
	wdt-canary)   cmd_wdt_canary "$@" ;;
	wdt-canary-result) cmd_wdt_canary_result ;;
	*)
		echo "Usage: $0 {status|test-abi|test-persist|kmod-dry-run|dry-run|boot-once|auto-boot|enable-auto|disable-auto|dump-log|clear-trial|wdt-canary [sec]|wdt-canary-result}"
		exit 2
		;;
esac
