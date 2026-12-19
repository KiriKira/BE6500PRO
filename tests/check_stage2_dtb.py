#!/usr/bin/env python3
"""CI gate: the stage-2 (6.18) DTB we ship must keep every stock firmware/TZ
no-map region reserved.

Part of that coverage (tzapp/bootloader/sbl/tz/smem/q6) comes from the SoC
dtsi of the immortalwrt tree, not from this repo's DTS, so it can only be
verified on the DTB the OpenWrt build actually produced. Runs the host build of
rd08-kexec-load --check-reserved against it, with the stock /proc/iomem layout.

Usage: check_stage2_dtb.py <host-rd08-kexec-load> <Image> <rd08.dtb>
"""
import os
import subprocess
import sys
import tempfile

# Stock 5.4.213 /proc/iomem System RAM (docs/UBOOT_REVERSE_ENGINEERING.md).
STOCK_IOMEM = """40000000-49afffff : System RAM
4d300000-4dafffff : System RAM
4ec00000-51dfffff : System RAM
55000000-561fffff : System RAM
56300000-7f6fffff : System RAM
"""


def main():
    if len(sys.argv) != 4:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    loader, image, dtb = sys.argv[1:]
    with tempfile.TemporaryDirectory() as d:
        iomem = os.path.join(d, "iomem")
        with open(iomem, "w") as f:
            f.write(STOCK_IOMEM)
        r = subprocess.run(
            [loader, "--kernel", image, "--dtb", dtb, "--iomem", iomem,
             "--kallsyms", "/dev/null", "--check-reserved"],
            capture_output=True, text=True,
        )
    sys.stdout.write(r.stdout)
    sys.stderr.write(r.stderr)
    if r.returncode != 0:
        print("ERROR: stage-2 DTB %s leaves stock firmware/TZ memory unreserved -- refusing to ship it" % dtb,
              file=sys.stderr)
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
