#!/usr/bin/env python3
"""Test rd08-kexec-load ARM64 Image validation, /proc/iomem checks, and dry-run plan."""

import os
import struct
import subprocess
import sys
import tempfile

RD08_IOMEM = """\
3ab00000-3abecfff : edma
40000000-49afffff : System RAM
  40080000-40abffff : Kernel code
  40ac0000-40b4ffff : reserved
  40b50000-40c95fff : Kernel data
4d300000-4dafffff : System RAM
4ec00000-51dfffff : System RAM
55000000-561fffff : System RAM
56300000-7f6fffff : System RAM
  7e4f4000-7e674fff : reserved
  7e675000-7e6d4fff : reserved
"""

RD08_KALLSYMS = """\
ffffffc010096e14 T smp_send_stop
ffffffc0100a1860 T __flush_dcache_area
ffffffc0100a1f58 T __ioremap
ffffffc0103ca844 T gic_cpu_if_down
ffffffc01048f598 T device_shutdown
ffffffc01049295c T syscore_shutdown
"""


def make_arm64_image(magic=0x644D5241, text_offset=0, image_size=0x01000000):
    img = bytearray(65536)
    struct.pack_into("<IIQQQQQQII", img, 0, 0x14000000, 0, text_offset, image_size, 0, 0, 0, 0, magic, 0)
    return bytes(img)


def make_minimal_dtb():
    st = bytearray()
    st += struct.pack(">I", 1) + b"\x00\x00\x00\x00"  # FDT_BEGIN_NODE ""
    st += struct.pack(">I", 2) + struct.pack(">I", 9)  # FDT_END_NODE, FDT_END
    off_struct = 40 + 16
    off_strings = off_struct + len(st)
    total = (off_strings + 7) & ~7
    hdr = struct.pack(">IIIIIIIIII", 0xD00DFEED, total, off_struct, off_strings, 40, 17, 16, 0, 0, len(st))
    return hdr + b"\x00" * 16 + st + b"\x00" * (total - off_strings)


def run_case(loader, img_bytes, dtb_bytes, iomem_path, ksym_path, extra_args, expect_ok):
    with tempfile.NamedTemporaryFile(delete=False) as kf, tempfile.NamedTemporaryFile(delete=False) as df:
        kf.write(img_bytes)
        df.write(dtb_bytes)
        kpath, dpath = kf.name, df.name
    try:
        res = subprocess.run(
            [loader, "--kernel", kpath, "--dtb", dpath, "--iomem", iomem_path, "--kallsyms", ksym_path, "--dry-run"] + extra_args,
            capture_output=True,
            text=True,
        )
        if expect_ok:
            assert res.returncode == 0, f"Expected OK, got rc={res.returncode}\n{res.stdout}\n{res.stderr}"
            assert "DRY-RUN PASSED." in res.stdout, res.stdout
        else:
            assert res.returncode != 0, f"Expected failure for {extra_args}, but got rc=0!\n{res.stdout}"
    finally:
        os.unlink(kpath)
        os.unlink(dpath)


def main():
    loader = sys.argv[1]
    with tempfile.NamedTemporaryFile("w", delete=False) as imf, tempfile.NamedTemporaryFile("w", delete=False) as ksf:
        imf.write(RD08_IOMEM)
        ksf.write(RD08_KALLSYMS)
        im_path, ks_path = imf.name, ksf.name

    try:
        good_img = make_arm64_image()
        bad_img = make_arm64_image(magic=0x12345678)
        dtb = make_minimal_dtb()

        # Valid placement in 660 MiB safe window
        run_case(loader, good_img, dtb, im_path, ks_path, ["--entry", "0x58000000"], True)
        # Reject loading inside TZ/WCNSS reserved zone
        run_case(loader, good_img, dtb, im_path, ks_path, ["--entry", "0x4a000000"], False)
        # Reject DTB overlapping ramoops@7e000000
        run_case(loader, good_img, dtb, im_path, ks_path, ["--entry", "0x58000000", "--dtb-addr", "0x7e000000"], False)
        # Reject DTB whose +RD08_DTB_TRACE_SLACK (64 B) spills into ramoops@7e000000
        run_case(loader, good_img, dtb, im_path, ks_path, ["--entry", "0x58000000", "--dtb-addr", "0x7dffff00"], False)
        # Reject DTB overlapping upper reserved region 0x7e4f4000
        run_case(loader, good_img, dtb, im_path, ks_path, ["--entry", "0x58000000", "--dtb-addr", "0x7e500000"], False)
        # Reject DTB overlapping kernel BSS
        run_case(loader, good_img, dtb, im_path, ks_path, ["--entry", "0x58000000", "--dtb-addr", "0x58100000"], False)
        # Reject corrupt ARM64 Image magic
        run_case(loader, bad_img, dtb, im_path, ks_path, ["--entry", "0x58000000"], False)

        print("test_kexec_dryrun: ALL PASSED")
    finally:
        os.unlink(im_path)
        os.unlink(ks_path)


if __name__ == "__main__":
    main()
