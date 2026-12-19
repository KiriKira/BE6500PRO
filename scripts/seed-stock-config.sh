#!/bin/sh
# Populate isolated Linux 6.18 OpenWrt overlay (/data/other_vol/openwrt) with
# stock Wi-Fi SSID/encryption/keys, WAN PPPoE credentials/MAC, and root shadow hash.
# Runs locally on stock MiWiFi 5.4.213 without altering stock configs or rebuilding Image.gz.
set -eu

OWRT_ROOT="${OWRT_ROOT:-/data/other_vol/openwrt}"
STOCK_SHADOW="${STOCK_SHADOW:-/etc/shadow}"
UCI_BIN="${UCI_BIN:-uci}"
MIN_FREE_KB="${MIN_FREE_KB:-4096}"
SKIP_DF_CHECK="${SKIP_DF_CHECK:-0}"

SEED_DIR="$OWRT_ROOT/data/seed"
UPPER_ETC="$OWRT_ROOT/upper/etc"
UCI_DEFAULTS_DIR="$UPPER_ETC/uci-defaults"
HOTPLUG_WIFI_DIR="$UPPER_ETC/hotplug.d/ieee80211"
WORK_ETC="$OWRT_ROOT/work/etc"
STATE_DIR="$OWRT_ROOT/state"

# Target paths as seen after Linux 6.18 mounts /mnt/other_vol/openwrt
TARGET_SEED_DIR="/mnt/other_vol/openwrt/data/seed"
TARGET_STATE_DIR="/mnt/other_vol/openwrt/state"

check_free_space() {
	[ "$SKIP_DF_CHECK" = "1" ] && return 0
	local check_path="$OWRT_ROOT"
	while [ ! -d "$check_path" ] && [ "$check_path" != "/" ]; do
		check_path="$(dirname "$check_path")"
	done
	local avail_kb
	avail_kb="$(df -k "$check_path" 2>/dev/null | awk 'NR==2 {print $4}')"
	if [ -z "$avail_kb" ] || [ "$avail_kb" -lt "$MIN_FREE_KB" ] 2>/dev/null; then
		echo "ERROR: insufficient free space under $check_path (${avail_kb:-?} KiB < $MIN_FREE_KB KiB)" >&2
		exit 1
	fi
}

write_seed_file() {
	local fname="$1"
	local fval="$2"
	local target="$SEED_DIR/$fname"
	(
		umask 077
		printf '%s\n' "$fval" > "$target"
	)
	chmod 600 "$target"
}

find_primary_ap_iface() {
	local target_dev="$1"
	local sec dev net mode bh
	for sec in $("$UCI_BIN" show wireless 2>/dev/null | awk -F= '$2 == "wifi-iface" { s = $1; sub(/^wireless\./, "", s); if (s !~ /\./) print s }'); do
		dev="$("$UCI_BIN" -q get "wireless.${sec}.device" 2>/dev/null || true)"
		[ "$dev" = "$target_dev" ] || continue
		net="$("$UCI_BIN" -q get "wireless.${sec}.network" 2>/dev/null || true)"
		[ "$net" = "lan" ] || continue
		mode="$("$UCI_BIN" -q get "wireless.${sec}.mode" 2>/dev/null || true)"
		[ "$mode" = "ap" ] || continue
		bh="$("$UCI_BIN" -q get "wireless.${sec}.backhaul" 2>/dev/null || true)"
		[ "$bh" = "1" ] && continue
		printf '%s\n' "$sec"
		return 0
	done
	return 1
}

extract_band_wifi() {
	local tag="$1"
	local dev="$2"
	local sec country ssid key sae sae_pass enc hidden w

	rm -f \
		"$SEED_DIR/wifi${tag}_ssid" \
		"$SEED_DIR/wifi${tag}_key" \
		"$SEED_DIR/wifi${tag}_country" \
		"$SEED_DIR/wifi${tag}_hidden" \
		"$SEED_DIR/wifi${tag}_enc" \
		"$SEED_DIR/wifi${tag}_ieee80211w"

	sec="$(find_primary_ap_iface "$dev" || true)"
	if [ -z "$sec" ]; then
		echo "WARN: no primary AP wifi-iface found for $dev; skipping wifi${tag}" >&2
		return 1
	fi

	ssid="$("$UCI_BIN" -q get "wireless.${sec}.ssid" 2>/dev/null || true)"
	key="$("$UCI_BIN" -q get "wireless.${sec}.key" 2>/dev/null || true)"
	sae_pass="$("$UCI_BIN" -q get "wireless.${sec}.sae_password" 2>/dev/null || true)"
	if [ -z "$key" ] && [ -n "$sae_pass" ]; then
		key="$sae_pass"
	fi
	if [ -z "$ssid" ] || [ -z "$key" ]; then
		echo "WARN: missing ssid or key on wireless.${sec}; skipping wifi${tag}" >&2
		return 1
	fi

	country="$("$UCI_BIN" -q get "wireless.${dev}.country" 2>/dev/null || true)"
	[ -n "$country" ] || country="CN"

	hidden="$("$UCI_BIN" -q get "wireless.${sec}.hidden" 2>/dev/null || true)"
	[ -n "$hidden" ] || hidden="0"

	sae="$("$UCI_BIN" -q get "wireless.${sec}.sae" 2>/dev/null || true)"
	if [ "$sae" = "1" ]; then
		enc="sae-mixed"
	else
		enc="psk2"
	fi

	w="$("$UCI_BIN" -q get "wireless.${sec}.ieee80211w" 2>/dev/null || true)"
	if [ -z "$w" ] && [ "$enc" = "sae-mixed" ]; then
		w="1"
	fi

	write_seed_file "wifi${tag}_ssid" "$ssid"
	write_seed_file "wifi${tag}_key" "$key"
	write_seed_file "wifi${tag}_country" "$country"
	write_seed_file "wifi${tag}_hidden" "$hidden"
	write_seed_file "wifi${tag}_enc" "$enc"
	if [ -n "$w" ]; then
		write_seed_file "wifi${tag}_ieee80211w" "$w"
	fi

	printf 'wifi%s: dev=%s sec=%s ssid=%s enc=%s country=%s hidden=%s ieee80211w=%s key_len=%d\n' \
		"$tag" "$dev" "$sec" "$ssid" "$enc" "$country" "$hidden" "${w:-none}" "${#key}"
	return 0
}

extract_wan_pppoe() {
	local proto user pass mac ipv6
	rm -f \
		"$SEED_DIR/wan_proto" \
		"$SEED_DIR/wan_user" \
		"$SEED_DIR/wan_pass" \
		"$SEED_DIR/wan_mac" \
		"$SEED_DIR/wan_ipv6"

	proto="$("$UCI_BIN" -q get network.wan.proto 2>/dev/null || true)"
	if [ "$proto" != "pppoe" ]; then
		echo "wan: proto=${proto:-unset} (not pppoe; skipping WAN credential seed)"
		return 0
	fi

	user="$("$UCI_BIN" -q get network.wan.username 2>/dev/null || true)"
	pass="$("$UCI_BIN" -q get network.wan.password 2>/dev/null || true)"
	mac="$("$UCI_BIN" -q get network.wan.macaddr 2>/dev/null || true)"
	ipv6="$("$UCI_BIN" -q get network.wan.ipv6 2>/dev/null || true)"
	[ -n "$ipv6" ] || ipv6="auto"

	if [ -z "$user" ] || [ -z "$pass" ]; then
		echo "WARN: network.wan.proto=pppoe but username/password empty; skipping WAN seed" >&2
		return 1
	fi

	write_seed_file "wan_proto" "$proto"
	write_seed_file "wan_user" "$user"
	write_seed_file "wan_pass" "$pass"
	[ -n "$mac" ] && write_seed_file "wan_mac" "$mac"
	write_seed_file "wan_ipv6" "$ipv6"

	printf 'wan: proto=pppoe mac=%s ipv6=%s user_len=%d pass_len=%d\n' \
		"${mac:-default}" "$ipv6" "${#user}" "${#pass}"
	return 0
}

extract_root_shadow() {
	local root_hash prefix
	rm -f "$SEED_DIR/root_hash"

	[ -r "$STOCK_SHADOW" ] || {
		echo "WARN: $STOCK_SHADOW not readable; skipping root shadow seed" >&2
		return 1
	}

	root_hash="$(awk -F: '$1 == "root" { print $2; exit }' "$STOCK_SHADOW")"
	case "$root_hash" in
		""|"*"|"!"|"!!"|"x")
			echo "WARN: no active password hash for root in $STOCK_SHADOW; skipping root shadow seed" >&2
			return 1
			;;
	esac

	write_seed_file "root_hash" "$root_hash"
	prefix="$(printf '%s' "$root_hash" | cut -c1-4)"
	printf 'root_shadow: prefix=%s len=%d\n' "$prefix" "${#root_hash}"
	return 0
}

install_overlay_scripts() {
	cat > "$UPPER_ETC/rd08-apply-stock-wifi.sh" << EOF
#!/bin/sh
# Idempotently apply seeded stock Wi-Fi settings onto mac80211 radios on Linux 6.18.
set -eu

SEED_DIR="$TARGET_SEED_DIR"
STATE_DIR="$TARGET_STATE_DIR"
LOCK_FILE="/var/lock/network-config.lock"
LOCK_HELD=0

read_seed() {
	local fname="\$1"
	local varname="\$2"
	local val=""
	if [ -f "\$SEED_DIR/\$fname" ]; then
		IFS= read -r val < "\$SEED_DIR/\$fname" || true
	fi
	eval "\$varname=\\\$val"
}

release_lock() {
	if [ "\$LOCK_HELD" = "1" ] && command -v lock >/dev/null 2>&1; then
		lock -u "\$LOCK_FILE" 2>/dev/null || true
		LOCK_HELD=0
	fi
}

trap release_lock EXIT INT TERM

[ -d "\$SEED_DIR" ] || exit 0
mkdir -p /var/lock "\$STATE_DIR"
if command -v lock >/dev/null 2>&1; then
	lock "\$LOCK_FILE"
	LOCK_HELD=1
fi

uci show wireless >/dev/null 2>&1 || exit 0

changed=0
imported_bands=""
all_devs="\$(uci show wireless 2>/dev/null | awk -F= '\$2 == "wifi-device" { s = \$1; sub(/^wireless\\./, "", s); if (s !~ /\\./) print s }')"
all_ifaces="\$(uci show wireless 2>/dev/null | awk -F= '\$2 == "wifi-iface" { s = \$1; sub(/^wireless\\./, "", s); if (s !~ /\\./) print s }')"

for dev in \$all_devs; do
	band_raw="\$(uci -q get "wireless.\${dev}.band" 2>/dev/null || true)"
	case "\$band_raw" in
		2g|2G) band="2g" ;;
		5g|5G) band="5g" ;;
		*) continue ;;
	esac

	[ -f "\$STATE_DIR/wifi_imported_\${band}" ] && continue

	read_seed "wifi\${band}_ssid" ssid
	read_seed "wifi\${band}_key" key
	[ -n "\$ssid" ] && [ -n "\$key" ] || continue

	read_seed "wifi\${band}_country" country
	[ -n "\$country" ] || country="CN"
	read_seed "wifi\${band}_enc" enc
	[ -n "\$enc" ] || enc="psk2"
	read_seed "wifi\${band}_hidden" hidden
	read_seed "wifi\${band}_ieee80211w" ieee_w

	iface=""
	if [ "\$(uci -q get "wireless.default_\${dev}.device" 2>/dev/null || true)" = "\$dev" ]; then
		iface="default_\${dev}"
	else
		for cand in \$all_ifaces; do
			if [ "\$(uci -q get "wireless.\${cand}.device" 2>/dev/null || true)" = "\$dev" ]; then
				iface="\$cand"
				break
			fi
		done
	fi
	[ -n "\$iface" ] || continue

	uci set "wireless.\${dev}.country=\$country"
	uci set "wireless.\${dev}.disabled=0"
	uci set "wireless.\${iface}.ssid=\$ssid"
	uci set "wireless.\${iface}.encryption=\$enc"
	uci set "wireless.\${iface}.key=\$key"
	uci set "wireless.\${iface}.disabled=0"
	if [ "\$hidden" = "1" ]; then
		uci set "wireless.\${iface}.hidden=1"
	else
		uci -q delete "wireless.\${iface}.hidden" 2>/dev/null || true
	fi
	if [ -n "\$ieee_w" ]; then
		uci set "wireless.\${iface}.ieee80211w=\$ieee_w"
	fi

	changed=1
	imported_bands="\${imported_bands}\${imported_bands:+ }\${band}"
done

if [ "\$changed" = "1" ]; then
	uci commit wireless
	for band in \$imported_bands; do
		date > "\$STATE_DIR/wifi_imported_\${band}" 2>/dev/null || echo "imported" > "\$STATE_DIR/wifi_imported_\${band}"
	done
	sync
	release_lock
	if command -v ubus >/dev/null 2>&1; then
		ubus call service event '{"type":"config.change","data":{"package":"wireless"}}' >/dev/null 2>&1 || true
	fi
	command -v wifi >/dev/null 2>&1 && wifi reload >/dev/null 2>&1 || true
	command -v logger >/dev/null 2>&1 && logger -t rd08-wifi-import "Applied stock Wi-Fi config for bands: \$imported_bands" || true
fi

exit 0
EOF
	chmod 755 "$UPPER_ETC/rd08-apply-stock-wifi.sh"

	cat > "$HOTPLUG_WIFI_DIR/20-rd08-wifi-import" << 'EOF'
#!/bin/sh
[ "${ACTION:-}" = "add" ] && [ -x /etc/rd08-apply-stock-wifi.sh ] && /etc/rd08-apply-stock-wifi.sh >/dev/null 2>&1 || true
EOF
	chmod 755 "$HOTPLUG_WIFI_DIR/20-rd08-wifi-import"

	cat > "$UCI_DEFAULTS_DIR/99z-rd08-import-stock" << EOF
#!/bin/sh
# One-shot first-boot importer on Linux 6.18 for stock root hash, WAN PPPoE, and Wi-Fi.
# Runs after 99-rd08-network; OpenWrt /etc/init.d/boot removes this script upon exit 0.
set -eu

SEED_DIR="$TARGET_SEED_DIR"

read_seed() {
	local fname="\$1"
	local varname="\$2"
	local val=""
	if [ -f "\$SEED_DIR/\$fname" ]; then
		IFS= read -r val < "\$SEED_DIR/\$fname" || true
	fi
	eval "\$varname=\\\$val"
}

[ -d "\$SEED_DIR" ] || exit 0

# 1. Preserve stock root password hash so SSH/LuCI work seamlessly in Linux 6.18
read_seed "root_hash" root_hash
if [ -n "\$root_hash" ] && [ -f /etc/shadow ]; then
	export RD08_ROOT_HASH="\$root_hash"
	awk -F: 'BEGIN { OFS=":"; h = ENVIRON["RD08_ROOT_HASH"] } \$1 == "root" && h != "" { \$2 = h } { print }' /etc/shadow > /etc/shadow.rd08tmp
	mv -f /etc/shadow.rd08tmp /etc/shadow
	chmod 600 /etc/shadow
	unset RD08_ROOT_HASH
fi

# 2. Configure WAN PPPoE credentials + MAC if stock uses PPPoE
read_seed "wan_proto" wan_proto
read_seed "wan_user" wan_user
read_seed "wan_pass" wan_pass
read_seed "wan_mac" wan_mac
read_seed "wan_ipv6" wan_ipv6
if [ "\$wan_proto" = "pppoe" ] && [ -n "\$wan_user" ] && [ -n "\$wan_pass" ]; then
	uci set network.wan.proto='pppoe'
	uci set "network.wan.username=\$wan_user"
	uci set "network.wan.password=\$wan_pass"
	uci set network.wan.peerdns='1'
	uci set "network.wan.ipv6=\${wan_ipv6:-auto}"
	if [ -n "\$wan_mac" ]; then
		uci set network.wan_dev='device'
		uci set network.wan_dev.name='wan'
		uci set "network.wan_dev.macaddr=\$wan_mac"
	fi
	if uci -q get network.wan6 >/dev/null 2>&1; then
		uci set network.wan6.disabled='1'
	fi
	uci commit network
fi

# 3. Ensure a delayed Wi-Fi migration pass runs via /etc/rc.local if wireless detection was deferred
if ! grep -q 'rd08-apply-stock-wifi\.sh' /etc/rc.local 2>/dev/null; then
	RETRY_LINE='(sleep 8; /etc/rd08-apply-stock-wifi.sh) >/dev/null 2>&1 &'
	if [ -f /etc/rc.local ] && grep -q '^exit 0' /etc/rc.local; then
		awk -v line="\$RETRY_LINE" '!done && \$0 ~ /^exit 0/ { print line; done=1 } { print }' /etc/rc.local > /etc/rc.local.rd08tmp
		mv -f /etc/rc.local.rd08tmp /etc/rc.local
	elif [ -f /etc/rc.local ]; then
		printf '%s\n' "\$RETRY_LINE" >> /etc/rc.local
	fi
fi

# 4. Run Wi-Fi migration pass immediately in case PHYs are already detected
if [ -x /etc/rd08-apply-stock-wifi.sh ]; then
	/etc/rd08-apply-stock-wifi.sh >/dev/null 2>&1 || true
fi

sync
exit 0
EOF
	chmod 755 "$UCI_DEFAULTS_DIR/99z-rd08-import-stock"
}

main() {
	check_free_space

	mkdir -p "$SEED_DIR" "$UCI_DEFAULTS_DIR" "$HOTPLUG_WIFI_DIR" "$WORK_ETC" "$STATE_DIR"
	chmod 700 "$SEED_DIR"
	chmod 755 "$OWRT_ROOT/upper" "$UPPER_ETC" "$UCI_DEFAULTS_DIR" \
		"$UPPER_ETC/hotplug.d" "$HOTPLUG_WIFI_DIR" \
		"$OWRT_ROOT/work" "$WORK_ETC" "$STATE_DIR"

	# Guard: never pre-create upper/etc/config/{network,system,wireless}
	if [ -d "$UPPER_ETC/config" ]; then
		for cfg in network system wireless; do
			if [ -e "$UPPER_ETC/config/$cfg" ]; then
				echo "WARN: $UPPER_ETC/config/$cfg already exists on overlay" >&2
			fi
		done
	fi

	echo "=== Seeding isolated 6.18 config under $OWRT_ROOT ==="
	# Each extractor returns 1 on a WARN (item missing on this stock setup, e.g.
	# only one band configured). Under `set -e` a bare call would abort the whole
	# seed and leave NOTHING written; count skips instead and keep going.
	skipped=""
	extract_band_wifi "2g" "wifi0" || skipped="$skipped wifi2g"
	extract_band_wifi "5g" "wifi1" || skipped="$skipped wifi5g"
	extract_wan_pppoe || skipped="$skipped wan"
	extract_root_shadow || skipped="$skipped root_shadow"
	install_overlay_scripts

	# Clear stale import markers only when 6.18 has not generated /etc/config/wireless yet
	if [ ! -e "$UPPER_ETC/config/wireless" ]; then
		rm -f "$STATE_DIR"/wifi_imported_*
	fi

	sync
	if [ -n "$skipped" ]; then
		echo "=== Seed completed with skipped item(s):${skipped} (see WARN above; 6.18 keeps its defaults for those) ==="
	else
		echo "=== Seed completed cleanly (secrets stored chmod 600 in $SEED_DIR) ==="
	fi
}

main "$@"
