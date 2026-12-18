#!/usr/bin/env bash
# Apply the Xiaomi BE6500 Pro (RD08) board port, isolated overlay/rollback files,
# and eBPF/BTF/nftables kernel config onto a VIKINGYFY/immortalwrt (owrt) checkout.
set -euo pipefail

if [ "$#" -ne 1 ]; then
	echo "Usage: $0 <path-to-immortalwrt-checkout>" >&2
	exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
WRT_DIR="$(cd "$1" && pwd)"

[ -f "$WRT_DIR/target/linux/qualcommbe/image/ipq53xx.mk" ] || {
	echo "ERROR: $WRT_DIR does not look like a VIKINGYFY/immortalwrt (qualcommbe) tree" >&2
	exit 1
}

echo "==> Installing RD08 Device Tree..."
cp -f "$PORT_DIR/dts/ipq5322-xiaomi-be6500-pro.dts" \
	"$WRT_DIR/target/linux/qualcommbe/dts/ipq5322-xiaomi-be6500-pro.dts"

echo "==> Patching target/linux/qualcommbe/image/ipq53xx.mk..."
IPQ53XX_MK="$WRT_DIR/target/linux/qualcommbe/image/ipq53xx.mk"
if ! grep -q 'Device/xiaomi_be6500-pro' "$IPQ53XX_MK"; then
	cat >> "$IPQ53XX_MK" << 'EOF'

define Device/xiaomi_be6500-pro
	$(call Device/FitImage)
	$(call Device/UbiFit)
	DEVICE_VENDOR := Xiaomi
	DEVICE_MODEL := BE6500 Pro
	DEVICE_DTS := ipq5322-xiaomi-be6500-pro
	DEVICE_DTS_CONFIG := config@mi01.2
	BLOCKSIZE := 128k
	PAGESIZE := 2048
	SOC := ipq5322
	SUPPORTED_DEVICES += xiaomi,be6500-pro
	DEVICE_PACKAGES := ipq-wifi-xiaomi_be6500-pro
endef
TARGET_DEVICES += xiaomi_be6500-pro
EOF
fi

echo "==> Patching 02_network and 12-ath12k-caldata..."
NET_FILE="$WRT_DIR/target/linux/qualcommbe/ipq53xx/base-files/etc/board.d/02_network"
if [ -f "$NET_FILE" ] && ! grep -q 'xiaomi,be6500-pro' "$NET_FILE"; then
	python3 - "$NET_FILE" << 'PY'
import sys
path = sys.argv[1]
txt = open(path, "r", encoding="utf-8").read()
target = "\txiaomi,be6500)"
assert target in txt, f"Could not find {target!r} in {path}"
txt = txt.replace(target, "\txiaomi,be6500|\\\n\txiaomi,be6500-pro)", 1)
open(path, "w", encoding="utf-8").write(txt)
PY
fi

CAL_FILE="$WRT_DIR/target/linux/qualcommbe/ipq53xx/base-files/etc/hotplug.d/firmware/12-ath12k-caldata"
if [ -f "$CAL_FILE" ] && ! grep -q 'xiaomi,be6500-pro' "$CAL_FILE"; then
	python3 - "$CAL_FILE" << 'PY'
import sys
path = sys.argv[1]
txt = open(path, "r", encoding="utf-8").read()
# Replace both xiaomi,be6500 case entries (2.4G AHB + 5G QCN9274 PCIe, verified identical in RD08 /lib/read_caldata_to_fs.sh)
txt = txt.replace("\txiaomi,be6500)", "\txiaomi,be6500|\\\n\txiaomi,be6500-pro)")
open(path, "w", encoding="utf-8").write(txt)
PY
fi

echo "==> Adding ipq-wifi-xiaomi_be6500-pro board data..."
IPQ_WIFI_DIR="$WRT_DIR/package/firmware/ipq-wifi"
# RD08 Pro board data. Authoritative source = stock BDFs confirmed by reverse
# engineering (docs/WIFI_BRINGUP_EVIDENCE.md / REVIEW_FIXES.md §1): internal
# IPQ5332 board-id 0x12 (bdwlan.b12) and QCN9224 board-id 0x02
# (qcn9224/bdwlan.b0002). Drop the real blobs into openwrt/wifi-board/ to ship
# exact calibration (see its README). Otherwise fall back to the gl-be6500
# board data: same SoC (ipq5322) and same internal board-id 18, but its QCN9224
# is board-id 21 (RD08 is 2) so QCN tuning then relies on the ddwrt board-2.bin
# reference entry and should be replaced with the stock bdwlan.b0002.
# NOTE: do NOT source from xiaomi_be6500 -- that device is ipq5312, not ipq5322.
if [ -d "$IPQ_WIFI_DIR/src" ]; then
	for radio in ipq5332 qcn9274; do
		dst="$IPQ_WIFI_DIR/src/board-xiaomi_be6500-pro.$radio"
		drop="$PORT_DIR/wifi-board/board-xiaomi_be6500-pro.$radio"
		gl="$IPQ_WIFI_DIR/src/board-glinet_gl-be6500.$radio"
		if [ -f "$drop" ]; then
			cp -f "$drop" "$dst"
			echo "    [$radio] using RD08 stock BDF from wifi-board/"
		elif [ -f "$gl" ]; then
			cp -f "$gl" "$dst"
			if [ "$radio" = qcn9274 ]; then
				echo "    [$radio] WARNING: no RD08 BDF; fell back to gl-be6500 (board-id 21)." >&2
				echo "             RD08 QCN9224 is board-id 2 -- drop stock bdwlan.b0002 into wifi-board/." >&2
			else
				echo "    [$radio] no RD08 BDF; using gl-be6500 (same internal board-id 18)"
			fi
		else
			echo "    [$radio] WARNING: no board data (neither wifi-board/ nor gl-be6500 present);" >&2
			echo "             ipq-wifi-xiaomi_be6500-pro will be incomplete for this radio." >&2
		fi
	done
fi
if [ -f "$IPQ_WIFI_DIR/Makefile" ] && ! grep -q 'xiaomi_be6500-pro' "$IPQ_WIFI_DIR/Makefile"; then
	python3 - "$IPQ_WIFI_DIR/Makefile" << 'PY'
import sys
path = sys.argv[1]
txt = open(path, "r", encoding="utf-8").read()
assert "\txiaomi_be6500 \\" in txt, "Missing xiaomi_be6500 in ALLWIFIBOARDS"
txt = txt.replace("\txiaomi_be6500 \\", "\txiaomi_be6500 \\\n\txiaomi_be6500-pro \\", 1)
marker = "$(eval $(call generate-ipq-wifi-package,xiaomi_be6500,Xiaomi BE6500))"
assert marker in txt, "Missing generate-ipq-wifi-package for xiaomi_be6500"
txt = txt.replace(
    marker,
    marker + "\n$(eval $(call generate-ipq-wifi-package,xiaomi_be6500-pro,Xiaomi BE6500 Pro))",
    1,
)
open(path, "w", encoding="utf-8").write(txt)
PY
fi

echo "==> Installing isolated overlay & rollback rootfs files..."
mkdir -p "$WRT_DIR/files"
cp -af "$PORT_DIR/files/." "$WRT_DIR/files/"
chmod +x \
	"$WRT_DIR/files/etc/init.d/rd08-healthcheck" \
	"$WRT_DIR/files/etc/uci-defaults/99-rd08-network" \
	"$WRT_DIR/files/usr/sbin/rd08-reboot-stock"

echo "==> Installing RD08 eBPF/BTF/nftables .config..."
cp -f "$PORT_DIR/config/rd08-ebpf.config" "$WRT_DIR/.config"

echo "==> RD08 port applied successfully to $WRT_DIR"
