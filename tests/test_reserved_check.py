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

# (name, start, size) active stock no-map reserved-memory children, matching
# openwrt/dts/ipq5322-xiaomi-be6500-pro.dts + SoC dtsi (qcn9224_pcie0 is
# status="disabled" in stock FDT and dma_pool1@1 has no fixed reg).
FULL_RESERVED = [
    ("tzapp@49b00000", 0x49B00000, 0x00600000),
    ("bootloader@4a100000", 0x4A100000, 0x00400000),
    ("sbl@4a500000", 0x4A500000, 0x00100000),
    ("tz@4a600000", 0x4A600000, 0x00200000),
    ("smem@4a800000", 0x4A800000, 0x00100000),
    ("wcss@4a900000", 0x4A900000, 0x03000000),
    ("mlo_global_mem_0@4db00000", 0x4DB00000, 0x01100000),
    ("qcn9224_pcie1@51e00000", 0x51E00000, 0x03200000),
    ("rsvd_vendor@56200000", 0x56200000, 0x00100000),
    ("ramoops@41000000", 0x41000000, 0x00100000),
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
    for entry in reserved:
        name, start, size = entry[:3]
        status = entry[3] if len(entry) > 3 else None
        opts = entry[4] if len(entry) > 4 else {"no-map": True}
        st += _begin(name)
        st += _prop(strs, "reg", _reg(start, size))
        if opts.get("no-map", True):
            st += _prop(strs, "no-map", b"")
        if opts.get("reusable", False):
            st += _prop(strs, "reusable", b"")
        if status is not None:
            st += _prop(strs, "status", status.encode() + b"\x00")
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


def run_check(loader, dtb_bytes, expect_ok, extra_args=None):
    with tempfile.TemporaryDirectory() as d:
        kp = os.path.join(d, "Image")
        dp = os.path.join(d, "rd08.dtb")
        ip = os.path.join(d, "iomem")
        kp_f = open(kp, "wb"); kp_f.write(make_arm64_image()); kp_f.close()
        open(dp, "wb").write(dtb_bytes)
        open(ip, "w").write(IOMEM)
        cmd = [loader, "--kernel", kp, "--dtb", dp, "--iomem", ip,
               "--kallsyms", "/dev/null", "--entry", "0x58000000", "--check-reserved"]
        if extra_args:
            cmd += extra_args
        r = subprocess.run(cmd, capture_output=True, text=True)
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

    # Conforming DTB: every required active stock no-map region reserved -> accepted.
    run_check(loader, build_dtb(FULL_RESERVED), expect_ok=True)

    # Drop qcn9224_pcie1 -> one active region unprotected -> rejected.
    r = run_check(loader, build_dtb([x for x in FULL_RESERVED if x[0] != "qcn9224_pcie1@51e00000"]),
                  expect_ok=False)
    if "qcn9224_pcie1" not in r.stderr:
        print("FAIL: expected 'qcn9224_pcie1' flagged unprotected\nSTDERR:%s" % r.stderr)
        sys.exit(1)

    # Drop mlo_global_mem_0 -> rejected.
    r = run_check(loader, build_dtb([x for x in FULL_RESERVED if x[0] != "mlo_global_mem_0@4db00000"]),
                  expect_ok=False)
    if "mlo_global" not in r.stderr:
        print("FAIL: expected 'mlo_global' flagged unprotected\nSTDERR:%s" % r.stderr)
        sys.exit(1)

    # GPT #7: node WITHOUT `no-map` must be rejected for required no-map regions.
    no_nomap = [
        x if x[0] != "tz@4a600000" else (x[0], x[1], x[2], None, {"no-map": False})
        for x in FULL_RESERVED
    ]
    r = run_check(loader, build_dtb(no_nomap), expect_ok=False)
    if "WITHOUT `no-map`" not in r.stderr or "'tz'" not in r.stderr:
        print("FAIL: expected missing no-map rejected for tz\nSTDERR:%s" % r.stderr)
        sys.exit(1)

    # GPT #7: node marked `reusable` (CMA) must be rejected even if `no-map` were also present.
    reusable = [
        x if x[0] != "qcn9224_pcie1@51e00000" else (x[0], x[1], x[2], None, {"no-map": True, "reusable": True})
        for x in FULL_RESERVED
    ]
    r = run_check(loader, build_dtb(reusable), expect_ok=False)
    if "qcn9224_pcie1" not in r.stderr:
        print("FAIL: expected reusable qcn9224_pcie1 rejected\nSTDERR:%s" % r.stderr)
        sys.exit(1)

    # q6 tiled by two ADJACENT no-map nodes: merged span covers stock q6/wcss -> accepted.
    split = [x for x in FULL_RESERVED if x[0] != "wcss@4a900000"]
    split += [("q6_region@4a900000", 0x4A900000, 0x02000000),
              ("q6_etr@4c900000", 0x4C900000, 0x01000000)]
    run_check(loader, build_dtb(split), expect_ok=True)

    # Same split but with a 1 MiB hole -> q6/wcss unprotected -> rejected.
    holed = [x for x in FULL_RESERVED if x[0] != "wcss@4a900000"]
    holed += [("q6_region@4a900000", 0x4A900000, 0x02000000),
              ("q6_etr@4ca00000", 0x4CA00000, 0x00F00000)]
    r = run_check(loader, build_dtb(holed), expect_ok=False)
    if "q6/wcss" not in r.stderr:
        print("FAIL: expected 'q6/wcss' flagged unprotected\nSTDERR:%s" % r.stderr)
        sys.exit(1)

    # A status="disabled" node reserves nothing (kernel skips it) -> rejected.
    dis = [x if x[0] != "rsvd_vendor@56200000" else x + ("disabled",) for x in FULL_RESERVED]
    r = run_check(loader, build_dtb(dis), expect_ok=False)
    if "rsvd_vendor" not in r.stderr:
        print("FAIL: expected disabled 'rsvd_vendor' flagged unprotected\nSTDERR:%s" % r.stderr)
        sys.exit(1)

    # Explicit status="okay" still counts -> accepted.
    ok = [x if x[0] != "rsvd_vendor@56200000" else x + ("okay",) for x in FULL_RESERVED]
    run_check(loader, build_dtb(ok), expect_ok=True)

    # PR3-r2 P2 #2: trace PA inside stock RAM that overlaps Stage-2 wcss/q6_region
    # (0x4d400000 in [0x4a900000..0x4d900000)) must be rejected; safe PA 0x57400000 accepted.
    run_check(loader, build_dtb(FULL_RESERVED), expect_ok=True, extra_args=["--check-trace-pa", "0x57400000"])
    run_check(loader, build_dtb(FULL_RESERVED), expect_ok=False, extra_args=["--check-trace-pa", "0x4d400000"])
    # Even inside [0x56300000..0x7e000000), a Stage-2 DTB reserved-memory node at 0x57400000 must reject it.
    extra_rsv = FULL_RESERVED + [("extra_fw@57400000", 0x57400000, 0x00010000, None, {"no-map": False, "reusable": True})]
    r = run_check(loader, build_dtb(extra_rsv), expect_ok=False, extra_args=["--check-trace-pa", "0x57400000"])
    if "overlaps stage-2 DTB reserved region" not in r.stderr:
        print("FAIL: expected stage-2 DTB trace conflict error\nSTDERR:%s" % r.stderr)
        sys.exit(1)

    print("test_reserved_check: ALL PASSED")


if __name__ == "__main__":
    main()
