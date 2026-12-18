#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLCHAIN_DIR="$REPO_ROOT/.toolchain"
TARBALL_NAME="aarch64--musl--stable-2024.05-1.tar.xz"
TARBALL_URL="https://toolchains.bootlin.com/downloads/releases/toolchains/aarch64/tarballs/${TARBALL_NAME}"
EXTRACTED_DIR="$TOOLCHAIN_DIR/aarch64--musl--stable-2024.05-1"

mkdir -p "$TOOLCHAIN_DIR"

if [ ! -x "$EXTRACTED_DIR/bin/aarch64-buildroot-linux-musl-gcc" ]; then
    if [ ! -f "$TOOLCHAIN_DIR/$TARBALL_NAME" ]; then
        echo "==> Downloading Bootlin aarch64-musl toolchain..."
        curl -fL --retry 3 -o "$TOOLCHAIN_DIR/$TARBALL_NAME.part" "$TARBALL_URL"
        mv "$TOOLCHAIN_DIR/$TARBALL_NAME.part" "$TOOLCHAIN_DIR/$TARBALL_NAME"
    fi
    echo "==> Extracting $TARBALL_NAME..."
    tar -C "$TOOLCHAIN_DIR" -xf "$TOOLCHAIN_DIR/$TARBALL_NAME"
fi

CROSS_PREFIX="$EXTRACTED_DIR/bin/aarch64-buildroot-linux-musl-"
echo "==> Verifying toolchain at $EXTRACTED_DIR/bin"
"${CROSS_PREFIX}gcc" --version
"${CROSS_PREFIX}ld" --version
"${CROSS_PREFIX}readelf" --version | head -n 2
