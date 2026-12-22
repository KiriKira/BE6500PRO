#!/usr/bin/env bash
# Local build orchestrator for ImmortalWrt owrt (Linux 6.18) kexec bundle on a full build host.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$PORT_DIR/.." && pwd)"
SRC_DIR="${SRC_DIR:-$PORT_DIR/src/immortalwrt}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/dist/openwrt-6.18}"

REQUIRED_CMDS=(git make gcc g++ python3 flex bison dtc pahole zstd gzip tar rsync awk unzip perl)
MISSING=()
for c in "${REQUIRED_CMDS[@]}"; do
	command -v "$c" >/dev/null 2>&1 || MISSING+=("$c")
done

if [ "${#MISSING[@]}" -gt 0 ]; then
	echo "ERROR: missing required OpenWrt/BTF host build tools: ${MISSING[*]}" >&2
	echo "On Debian/Ubuntu install: build-essential flex bison gawk unzip rsync device-tree-compiler dwarves libelf-dev libssl-dev libncurses-dev zlib1g-dev zstd swig python3-pyelftools" >&2
	echo "Alternatively, push this repo to GitHub and trigger .github/workflows/build-rd08-6.18.yml." >&2
	exit 1
fi

if [ ! -d "$SRC_DIR/.git" ]; then
	mkdir -p "$(dirname "$SRC_DIR")"
	git clone --depth=1 --single-branch --branch owrt https://github.com/VIKINGYFY/immortalwrt.git "$SRC_DIR"
fi

"$PORT_DIR/scripts/apply-rd08-port.sh" "$SRC_DIR"

pushd "$SRC_DIR" >/dev/null
./scripts/feeds update -a
./scripts/feeds install -a
"$PORT_DIR/scripts/apply-rd08-port.sh" "$SRC_DIR"
make defconfig

# Ensure BTF & critical eBPF flags survived defconfig
grep -q '^CONFIG_KERNEL_DEBUG_INFO_BTF=y' .config || {
	echo "CONFIG_KERNEL_DEBUG_INFO=y" >> .config
	echo "# CONFIG_KERNEL_DEBUG_INFO_REDUCED is not set" >> .config
	echo "CONFIG_KERNEL_DEBUG_INFO_BTF=y" >> .config
	make defconfig
}

make -j"$(nproc)" V=s

# The image must really contain the fixed versions, not only the source tree.
python3 "$PORT_DIR/security/security-fixes.py" check-image \
	build_dir/target-aarch64_cortex-a53_musl/root-qualcommbe/lib/apk/db/installed

mkdir -p "$OUT_DIR"
KDIR_GLOB=(build_dir/target-aarch64_cortex-a53_musl/linux-qualcommbe_ipq53xx)
KDIR="${KDIR_GLOB[0]}"

IMAGE_IN="$KDIR/Image-initramfs"
[ -f "$IMAGE_IN" ] || IMAGE_IN="$KDIR/Image"
DTB_IN="$KDIR/image-ipq5322-xiaomi-be6500-pro.dtb"

gzip -9c "$IMAGE_IN" > "$OUT_DIR/Image.gz"
cp -f "$DTB_IN" "$OUT_DIR/rd08.dtb"
cp -f bin/targets/qualcommbe/ipq53xx/*xiaomi_be6500-pro* "$OUT_DIR/" 2>/dev/null || true

echo "==> Build complete! Bundle ready in $OUT_DIR:"
ls -lh "$OUT_DIR"
popd >/dev/null
