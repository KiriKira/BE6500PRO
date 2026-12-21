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
WDT_CANARY_FLAG="$STATE_DIR/wdt_canary"
WDT_CANARY_META="$STATE_DIR/wdt_canary.meta"
KEXEC_DEV="${KEXEC_DEV:-/dev/rd08_kexec}"
WDT_SEC="${WDT_SEC:-30}"
GRACE_SEC="${GRACE_SEC:-20}"
# Userspace dead-man: if the script wedges (a quiesce command sleeps, or we are
# signalled) the HW WDT can still be kept alive by the stock kernel's watchdog
# worker. This independent process forces a reboot-to-stock regardless.
# Default 120s leaves headroom for serial rproc_shutdown() waits inside stock
# `wifi unload` while still guaranteeing automatic recovery to stock 5.4.
DEADMAN_SEC="${DEADMAN_SEC:-120}"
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
	# measurable from last_boot.log after a rollback. Once QUIESCED=1, sync
	# every line to UBIFS so even an instant kernel oops (panic_on_oops=1,
	# panic=3) preserves the exact last command that ran.
	local msg="[rd08-kexec +$(uptime_s)s] $*"
	echo "$msg"
	if [ -d "$STATE_DIR" ]; then
		echo "$msg" >> "$LAST_BOOT_LOG" 2>/dev/null || true
		[ "$QUIESCED" = "1" ] && sync 2>/dev/null || true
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
	local deadman_cmd
	[ "$DEADMAN_SEC" -gt 0 ] 2>/dev/null || return 0
	deadman_cmd="sleep $DEADMAN_SEC; ( echo '=== DEADMAN FIRED ==='; echo w > /proc/sysrq-trigger 2>/dev/null || true; sleep 1; echo '--- ps ---'; ps 2>/dev/null; echo '--- lsmod ---'; lsmod 2>/dev/null; echo '--- dmesg tail ---'; dmesg 2>/dev/null | tail -n 120 ) >> '$LAST_BOOT_LOG' 2>/dev/null & sleep 3; sync & sleep 5; echo b > /proc/sysrq-trigger 2>/dev/null; sleep 2; reboot -f -n"
	if command -v setsid >/dev/null 2>&1; then
		setsid sh -c "$deadman_cmd" </dev/null >/dev/null 2>&1 &
	else
		( sh -c "$deadman_cmd" ) </dev/null >/dev/null 2>&1 &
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

	"$dumper" --kexec-dev /dev/rd08_kexec --dump-trace || rc_trace=$?
	if [ "$rc_trace" -eq 0 ] || [ "$rc_trace" -eq 3 ]; then
		"$dumper" --kexec-dev /dev/rd08_kexec || rc_ramoops=$?
	fi

	if [ "$loaded_here" = "1" ]; then
		rmmod rd08_kexec 2>/dev/null || true
	fi

	if [ "$rc_trace" -ne 0 ] && [ "$rc_trace" -ne 3 ]; then
		echo "ERROR: kernel-assisted trace (0x7e100000) readback failed (rc=$rc_trace)" >&2
		return 1
	fi
	if [ "$rc_ramoops" -ne 0 ] && [ "$rc_ramoops" -ne 3 ]; then
		echo "ERROR: kernel-assisted ramoops readback failed (rc=$rc_ramoops)" >&2
		return 1
	fi

	log "Kernel-assisted diagnostic RAM readback verified (0x41000000 ramoops + 0x7e100000 legacy trace via /dev/rd08_kexec; live RAM untouched)."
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
# (IRQs masked, CPU0 only, nobody petting) and let the KPSS WDT bite.
# Stock 5.4 exposes no hardware reset-reason register, so the best obtainable
# result from `wdt-canary-result` is INCONCLUSIVE (rc=2) with trace_preserved=yes.
# FAIL (rc=1, no bite) or never returning (stuck in Qualcomm download/crashdump
# mode -> power-cycle) means the rollback net is broken: do NOT run boot-once.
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
	log "  Expected: a warm reset into STOCK, then run: $0 wdt-canary-result"
	log "    (best obtainable result: INCONCLUSIVE rc=2 with trace_preserved=yes; stock 5.4 cannot report the reset source)"
	log "  Do NOT boot-once if no bite arrives (FAIL) or the router never comes back (download mode -> power-cycle)"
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
	local loaded_here=0 out_owned="" armed_boot="" armed_ts="" meta_pa="" meta_stamp="" verdict="" now_boot
	local owned_ok=no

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

	# The module stamps ONLY its legitimately allocated owned page (never
	# unowned fixed RAM). Read it back via RD08_KEXEC_IOC_READ_DIAG.
	if [ -x "$dumper" ] && [ -f "$ko" ] && [ -n "$meta_pa" ]; then
		if ! lsmod 2>/dev/null | grep -q '^rd08_kexec '; then
			insmod "$ko" 2>/dev/null && loaded_here=1 || true
		fi
		out_owned="$("$dumper" --kexec-dev "$KEXEC_DEV" --addr "$meta_pa" --dump-trace 2>&1)" || true
		echo "--- owned page $meta_pa ---"
		echo "$out_owned"
		[ "$loaded_here" = "1" ] && rmmod rd08_kexec 2>/dev/null || true
	fi
	[ -n "$meta_pa" ] && canary_stamp_ok "$out_owned" "$meta_stamp" "$armed_ts" && owned_ok=yes

	# Report the three facts independently. Stock 5.4 exposes no hardware
	# reset-reason register, so wdt_bite_confirmed is ALWAYS inconclusive and
	# this command NEVER emits PASS / exit 0 as an automated safety gate.
	echo "CHECK: rebooted=yes (boot_id changed)"
	if [ "$owned_ok" = "yes" ]; then
		verdict="INCONCLUSIVE-warm-reset"
		echo "CHECK: trace_preserved=yes owned=${meta_pa:-none} stamp=${meta_stamp:-unknown}"
		echo "CHECK: wdt_bite_confirmed=inconclusive (stock 5.4 exposes no hardware reset-reason register)"
		echo "RESULT: INCONCLUSIVE (warm reset after WDT arm observed; hardware reset source unverified) - board rebooted into stock ($(uname -r)) with owned post-arm stamp intact, but cannot prove reset source was KPSS WDT bite."
		mv "$WDT_CANARY_FLAG" "$WDT_CANARY_FLAG.done" 2>/dev/null || true
		echo "result $verdict $(date +%s)" >> "$WDT_CANARY_FLAG.done" 2>/dev/null || true
		rm -f "$WDT_CANARY_META"
		sync
		return 2
	fi

	verdict="INCONCLUSIVE-no-trace"
	echo "CHECK: trace_preserved=no (owned page ${meta_pa:-unknown} did not retain a matching WDT_CANARY stamp)"
	echo "CHECK: wdt_bite_confirmed=inconclusive (stock 5.4 exposes no hardware reset-reason register; cannot distinguish from cold power-cycle)"
	echo "RESULT: INCONCLUSIVE (rebooted, trace not preserved) - board rebooted into stock ($(uname -r)), but no post-arm trace proof survived."
	mv "$WDT_CANARY_FLAG" "$WDT_CANARY_FLAG.done" 2>/dev/null || true
	echo "result $verdict $(date +%s)" >> "$WDT_CANARY_FLAG.done" 2>/dev/null || true
	rm -f "$WDT_CANARY_META"
	sync
	return 4
}

rmmod_list() {
	local mod
	for mod in "$@"; do
		if lsmod 2>/dev/null | grep -q "^$mod "; then
			log "rmmod $mod: starting..."
			if rmmod "$mod" 2>/dev/null; then
				log "rmmod $mod: ok"
			else
				log "rmmod $mod: FAILED (still resident)"
			fi
		fi
	done
}

log_remoteproc_states() {
	local tag="$1" rp rp_name rp_state
	for rp in /sys/class/remoteproc/remoteproc*; do
		[ -e "$rp/state" ] || continue
		rp_name="$(cat "$rp/name" 2>/dev/null || echo '?')"
		rp_state="$(cat "$rp/state" 2>/dev/null || echo '?')"
		log "$tag: $(basename "$rp") name=$rp_name state=$rp_state"
	done
}

quiesce_stock_services() {
	log "Quiescing stock proxy, Bluetooth UART DMA, wifi, and NSS/PPE modules..."
	[ -x /etc/init.d/mi-singbox ] && /etc/init.d/mi-singbox stop 2>/dev/null || true
	[ -x /etc/init.d/docker ] && /etc/init.d/docker stop 2>/dev/null || true
	[ -x /etc/init.d/miwifi-roam ] && /etc/init.d/miwifi-roam stop 2>/dev/null || true
	# Stop Xiaomi Bluetooth Mesh gateway (miio_bt holds /dev/ttyMSM1 open,
	# driving 7884000.dma BLSP BAM RX DMA at ~30 transfers/s into System RAM;
	# neither msm_serial nor bam_dma has a platform_driver->shutdown(), and
	# closing /dev/ttyMSM1 invokes msm_shutdown() -> bam_dma_terminate_all()).
	[ -x /etc/init.d/miio_bt ] && /etc/init.d/miio_bt stop 2>/dev/null || true
	[ -x /etc/init.d/miio_client ] && /etc/init.d/miio_client stop 2>/dev/null || true
	[ -x /etc/init.d/nfc ] && /etc/init.d/nfc stop 2>/dev/null || true
	killall miwifi-discovery cab_meshd miio_bt bt_service miio_client miotcentralctld 2>/dev/null || true
	sleep 1
	local tty1_holders="" f t p
	for f in /proc/[0-9]*/fd/*; do
		t="$(readlink "$f" 2>/dev/null || true)"
		case "$t" in
			*ttyMSM1*)
				p="${f#/proc/}"
				p="${p%%/*}"
				kill -9 "$p" 2>/dev/null || true
				tty1_holders="$tty1_holders $p"
				;;
		esac
	done
	if [ -n "$tty1_holders" ]; then
		log "Force-killed remaining ttyMSM1 holder PIDs:$tty1_holders"
	else
		log "ttyMSM1 (BT UART BAM DMA) closed cleanly (0 holders)"
	fi

	if [ "$SKIP_RMMOD" = "1" ]; then
		log "WARNING: --no-rmmod active; skipping Wi-Fi/NSS teardown (stock device_shutdown does NOT stop Q6/CNSS/NSS)."
		wifi down 2>/dev/null || true
		ifdown wan 2>/dev/null || true
		for iface in br-lan br-miot eth0 eth1 wifi0 wifi1; do
			ip link set "$iface" down 2>/dev/null || true
		done
		log "lsmod after quiesce: $(lsmod 2>/dev/null | awk 'NR>1{print $1}' | tr '\n' ' ')"
		return 0
	fi

	# Hardware-verified quiesce on RD08 stock 5.4.213 (proven via crash_logbuf
	# + qca_ol.ko / ipq_cnss2.ko / qca-nss-dp.ko disassembly):
	#
	# 1) Stock `wifi down` already tears down all VAPs & PPE-DS VPs, suspends
	#    both Wi-Fi SoCs (disables DP + target interrupts), stops ALL three
	#    remoteprocs (`d100000.remoteproc`, `4ab000.remoteproc_pd1`,
	#    `QCN9224_PCI1`), tears down MHI channels, calls
	#    `cnss_power_off_device()`, and calls `cnss_pci_remove()`.
	# 2) We MUST NOT touch Xiaomi's MLD bonding netdevs (`hostap_mld0`,
	#    `bhap_mld0`, `bhsta_mld0`) and MUST NOT `rmmod wifi_3_0`/`qca_nss_dp`:
	#    - `iw dev <mld> del` panics inside kernel `bond_destroy_mlo()`.
	#    - `ip link set <*_mld0> down` emits NETDEV_DOWN -> qca_ol's netdev
	#      notifier only guards `strncmp(name, "mld", 3)` (not `*_mld0`),
	#      casts `struct bonding` as `osif_dev`, and panics in
	#      `wlan_vap_get_opmode("bhsta_ml")`.
	#    - Because those 3 MLDs stay UP (`rdev->opencount == 3`), `rmmod
	#      wifi_3_0` blocks forever in `wiphy_unregister()`; and `wifi_3_0` +
	#      `umac` hold `qca_nss_ppe_ds`/`qca_nss_ppe_vp` -> `qca_nss_dp`
	#      (whose `cleanup_module` also has an `iounmap`-before-`ndo_stop` bug).
	# 3) Bringing `eth0` and `eth1` DOWN runs `nss_dp_close()` ->
	#    `gmac_ops->link_state(0)` + `edma_disable_interrupts()` +
	#    `edma_cfg_{rx,tx}_napi_disable()` + `gmac_ops->close()`, silencing
	#    both Ethernet GMACs and EDMA interrupts cleanly without `rmmod`.
	if command -v wifi >/dev/null 2>&1; then
		log "Running stock 'wifi down' to stop VAPs, Q6 remoteprocs, and QCN9224 PCIe..."
		wifi down >> "$LAST_BOOT_LOG" 2>&1 || log "WARN: 'wifi down' returned non-zero"
	fi
	killall hostapd wpa_supplicant cnssdaemon 2>/dev/null || true

	log_remoteproc_states "remoteproc after wifi down"
	if [ -e /sys/bus/pci/devices/0001:01:00.0 ]; then
		log "PCIe 0001:01:00.0 after wifi down: PRESENT (enable=$(cat /sys/bus/pci/devices/0001:01:00.0/enable 2>/dev/null || echo '?'))"
	else
		log "PCIe 0001:01:00.0 after wifi down: REMOVED (cnss_pci_remove completed)"
	fi

	# Send PPPoE PADT after Wi-Fi teardown so the ISP tears the session down cleanly.
	log "Bringing down WAN/LAN/EDMA interfaces (GMAC close + EDMA IRQ/NAPI disable)..."
	ifdown wan 2>/dev/null || true

	# NOTE: `ip link set br-lan down` only disables bridge STP/forwarding on
	# slave ports; it does NOT call dev_close() on slave `bhap_mld0`, so it
	# will not trigger qca_ol's broken NETDEV_DOWN notifier.
	for iface in pppoe-wan eth0.1 eth0.2 eth1.3 eth1.4 br-lan br-miot eth0 eth1; do
		ip link set "$iface" down 2>/dev/null || true
	done
	eth0_f="$(cat /sys/class/net/eth0/flags 2>/dev/null || echo 0)"
	eth1_f="$(cat /sys/class/net/eth1/flags 2>/dev/null || echo 0)"
	if [ "$((eth0_f & 1))" -ne 0 ] || [ "$((eth1_f & 1))" -ne 0 ]; then
		sleep 1
		ip link set eth0 down 2>/dev/null || true
		ip link set eth1 down 2>/dev/null || true
		eth0_f="$(cat /sys/class/net/eth0/flags 2>/dev/null || echo 0)"
		eth1_f="$(cat /sys/class/net/eth1/flags 2>/dev/null || echo 0)"
	fi
	log "eth link state before kexec: eth0=$(cat /sys/class/net/eth0/operstate 2>/dev/null || echo '?')($eth0_f) eth1=$(cat /sys/class/net/eth1/operstate 2>/dev/null || echo '?')($eth1_f)"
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
	local loaded_here=0 meta_line="" saved_trace_pa="" saved_attempt_id="" trace_src="" owned_out="" trace_attempt_id=""

	if [ ! -c /dev/rd08_kexec ] && [ -f "$ko" ]; then
		if ! lsmod 2>/dev/null | grep -q '^rd08_kexec '; then
			insmod "$ko" 2>/dev/null && loaded_here=1 || true
		fi
	fi

	echo "================================================================"
	echo "1. KEXEC FLIGHT RECORDER (owned last_trace_pa / 0x7e100000 legacy)"
	echo "================================================================"
	if [ -x "$dumper" ]; then
		if [ -f "$LAST_TRACE_PA_FILE" ]; then
			meta_line="$(head -n 1 "$LAST_TRACE_PA_FILE" 2>/dev/null | tr -d '\r\n')"
			saved_trace_pa="$(echo "$meta_line" | sed -n 's/.*trace_pa=\(0x[0-9a-fA-F][0-9a-fA-F]*\).*/\1/p')"
			saved_attempt_id="$(echo "$meta_line" | sed -n 's/.*attempt_id=\(0x[0-9a-fA-F][0-9a-fA-F]*\).*/\1/p')"
			if [ -z "$saved_trace_pa" ]; then
				case "$meta_line" in
					0x*) saved_trace_pa="$(echo "$meta_line" | awk '{print $1}')" ;;
				esac
			fi
			[ -n "$saved_trace_pa" ] && trace_src="last_trace_pa"
		fi
		# Trusted fallback: boot-once truncates $LAST_BOOT_LOG at the start of every
		# attempt. If $LAST_TRACE_PA_FILE is absent (e.g. --allow-trace-file-fail),
		# recover BOTH trace_pa and attempt_id together from the current attempt's log.
		if [ -z "$saved_trace_pa" ] && [ -f "$LAST_BOOT_LOG" ]; then
			meta_line="$(grep 'module-owned PA 0x.*attempt_id=0x' "$LAST_BOOT_LOG" 2>/dev/null | tail -n 1 | tr -d '\r\n')"
			if [ -n "$meta_line" ]; then
				local rec_pa rec_id
				rec_pa="$(echo "$meta_line" | sed -n 's/.*module-owned PA \(0x[0-9a-fA-F][0-9a-fA-F]*\).*/\1/p')"
				rec_id="$(echo "$meta_line" | sed -n 's/.*attempt_id=\(0x[0-9a-fA-F][0-9a-fA-F]*\).*/\1/p')"
				if [ -n "$rec_pa" ] && [ -n "$rec_id" ]; then
					saved_trace_pa="$rec_pa"
					saved_attempt_id="$rec_id"
					trace_src="last_boot.log"
				fi
			fi
		fi
		if [ -n "$saved_trace_pa" ]; then
			echo "--- owned page $saved_trace_pa (source=$trace_src expected attempt_id=${saved_attempt_id:-none}) ---"
			owned_out="$("$dumper" --kexec-dev "$KEXEC_DEV" --addr "$saved_trace_pa" --dump-trace 2>&1)" || true
			echo "$owned_out"
			trace_attempt_id="$(echo "$owned_out" | sed -n 's/.*attempt_id *: *\(0x[0-9a-fA-F]*\).*/\1/p' | head -n 1)"
			if [ -n "$saved_attempt_id" ]; then
				if [ -n "$trace_attempt_id" ] && [ "$trace_attempt_id" = "$saved_attempt_id" ]; then
					echo "attempt_id: MATCH ($saved_attempt_id) - record belongs to the last EXEC attempt"
				elif [ -n "$trace_attempt_id" ]; then
					echo "attempt_id: STALE (trace=$trace_attempt_id != expected=$saved_attempt_id) - record is from an older attempt"
				else
					echo "attempt_id: MISSING (expected=$saved_attempt_id; owned trace page overwritten or not stamped)"
				fi
			fi
		else
			echo "(no last_trace_pa recorded)"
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
	echo "3. LINUX 6.18 RAMOOPS / PANIC / CONSOLE LOG (0x41000000)"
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
