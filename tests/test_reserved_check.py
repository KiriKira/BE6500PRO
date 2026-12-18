#!/usr/bin/env python3
"""Offline test for rd08-kexec-load --check-reserved.

Builds synthetic ARM64 Image + FDT + /proc/iomem inputs and verifies that the
loader accepts a stage-2 DTB that reserves every stock firmware/TZ no-map region
and rejects one that drops any of them (stock FDT evidence:
docs/UBOOT_REVERSE_ENGINEERING.md).
"""
import os
import struct
import subprocess
import sys
import tempfile

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_END = 9

# (name, start, size) reserved-memory children. The merged mlo/qcn9224 node
# covers the three stock carveouts 0x4db00000..0x55000000 in one region, exactly
# as openwrt/dts/ipq5322-xiaomi-be6500-pro.dts declares it.
FULL_RESERVED = [
    ("tzapp@49b00000", 0x49B00000, 0x00600000),
    ("bootloader@4a100000", 0x4A100000, 0x00400000),
    ("sbl@4a500000", 0x4A500000, 0x00100000),
    ("tz@4a600000", 0x4A600000, 0x00200000),
    ("smem@4a800000", 0x4A800000, 0x00100000),
    ("q6@4a900000", 0x4A900000, 0x03000000),
    ("mlo_qcn9224@4db00000", 0x4DB00000, 0x07500000),
    ("rsvd_vendor@56200000", 0x56200000, 0x00100000),
    ("kexec_trace_low@57f00000", 0x57F00000, 0x00001000),
    ("ramoops@7e000000", 0x7E000000, 0x00100000),
    ("dma_pool1@7f700000", 0x7F700000, 0x00900000),
]


class StringTable:
    def __init__(self):
        self.buf = bytearray()
        self.off = {}

    def add(self, name):
        if name in self.off:
            return self.off[name]
        o = len(self.buf)
        self.buf += name.encode() + b"\x00"
        self.off[name] = o
        return o


def _begin(name):
    b = struct.pack(">I", FDT_BEGIN_NODE) + name.encode() + b"\x00"
    while len(b) % 4:
        b += b"\x00"
    return b


def _prop(strs, name, data):
    return struct.pack(">III", FDT_PROP, len(data), strs.add(name)) + _pad4(data)


def _pad4(data):
    data = bytes(data)
    while len(data) % 4:
        data += b"\x00"
    return data


def _reg(start, size):
    return struct.pack(">QQ", start, size)  # #address-cells=2, #size-cells=2


def build_dtb(reserved):
    strs = StringTable()
    st = bytearray()
    st += _begin("")  # root
    st += _prop(strs, "#address-cells", struct.pack(">I", 2))
    st += _prop(strs, "#size-cells", struct.pack(">I", 2))
    st += _begin("reserved-memory")
    st += _prop(strs, "#address-cells", struct.pack(">I", 2))
    st += _prop(strs, "#size-cells", struct.pack(">I", 2))
    st += _prop(strs, "ranges", b"")
    for name, start, size in reserved:
        st += _begin(name)
        st += _prop(strs, "reg", _reg(start, size))
        st += _prop(strs, "no-map", b"")
        st += struct.pack(">I", FDT_END_NODE)
    st += struct.pack(">I", FDT_END_NODE)  # close reserved-memory
    st += struct.pack(">I", FDT_END_NODE)  # close root
    st += struct.pack(">I", FDT_END)

    off_rsv = 40
    rsvmap = struct.pack(">QQ", 0, 0)  # empty terminator
    off_struct = off_rsv + len(rsvmap)
    off_strings = off_struct + len(st)
    total = off_strings + len(strs.buf)
    hdr = struct.pack(
        ">IIIIIIIIII",
        FDT_MAGIC, total, off_struct, off_strings, off_rsv,
        17, 16, 0, len(strs.buf), len(st),
    )
    return bytes(hdr) + rsvmap + bytes(st) + bytes(strs.buf)


def make_arm64_image(image_size=0x01000000):
    img = bytearray(4096)
    struct.pack_into("<IIQQQQQQII", img, 0, 0x14000000, 0, 0, image_size, 0, 0, 0, 0, 0x644D5241, 0)
    return bytes(img)


IOMEM = """40000000-49afffff : System RAM
4d300000-4dafffff : System RAM
4ec00000-51dfffff : System RAM
55000000-561fffff : System RAM
56300000-7f6fffff : System RAM
"""


def run_check(loader, dtb_bytes, expect_ok):
    with tempfile.TemporaryDirectory() as d:
        kp = os.path.join(d, "Image")
        dp = os.path.join(d, "rd08.dtb")
        ip = os.path.join(d, "iomem")
        kp_f = open(kp, "wb"); kp_f.write(make_arm64_image()); kp_f.close()
        open(dp, "wb").write(dtb_bytes)
        open(ip, "w").write(IOMEM)
        r = subprocess.run(
            [loader, "--kernel", kp, "--dtb", dp, "--iomem", ip,
             "--kallsyms", "/dev/null", "--entry", "0x58000000", "--check-reserved"],
            capture_output=True, text=True,
        )
        ok = (r.returncode == 0)
        if ok != expect_ok:
            print("FAIL: expected ok=%s got rc=%d\nSTDOUT:%s\nSTDERR:%s"
                  % (expect_ok, r.returncode, r.stdout, r.stderr))
            sys.exit(1)
        return r


def main():
    if len(sys.argv) != 2:
        print("usage: test_reserved_check.py <loader>")
        sys.exit(2)
    loader = sys.argv[1]

    # Conforming DTB: every required stock region reserved -> accepted.
    run_check(loader, build_dtb(FULL_RESERVED), expect_ok=True)

    # Drop dma_pool1 -> one region unprotected -> rejected.
    run_check(loader, build_dtb([r for r in FULL_RESERVED if r[0] != "dma_pool1@7f700000"]),
              expect_ok=False)

    # Drop the merged mlo/qcn9224 node -> three stock carveouts unprotected -> rejected.
    r = run_check(loader, build_dtb([x for x in FULL_RESERVED if x[0] != "mlo_qcn9224@4db00000"]),
                  expect_ok=False)
    for needle in ("mlo_global", "qcn9224_pcie0", "qcn9224_pcie1"):
        if needle not in r.stderr:
            print("FAIL: expected '%s' flagged unprotected\nSTDERR:%s" % (needle, r.stderr))
            sys.exit(1)

    print("test_reserved_check: ALL PASSED")


if __name__ == "__main__":
    main()
