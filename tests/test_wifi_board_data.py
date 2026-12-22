#!/usr/bin/env python3
"""Offline test: RD08 Wi-Fi board data reaches ath12k in a loadable format.

1. The committed stock blobs are raw bdwlan BDFs (no board-2.bin magic) whose
   sha256 matches openwrt/wifi-board/README.blobs.md.
2. ath12k-board2.py builds a container that a byte-for-byte re-implementation of
   the driver's lookup resolves to the exact raw BDF, and rejects wrong names.
3. Running the real apply-rd08-port.sh against a minimal fake immortalwrt tree
   installs, per radio, a board-2.bin keyed by the name ath12k builds
   ("bus=<ahb|pci>,qmi-chip-id=0,qmi-board-id=<18|2>") plus the raw BDF as the
   board.bin fallback.
"""
import hashlib
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

from test_security_fixes import make_tree as make_security_tree

REPO = pathlib.Path(__file__).resolve().parent.parent
TOOL = REPO / "openwrt" / "scripts" / "ath12k-board2.py"
APPLY = REPO / "openwrt" / "scripts" / "apply-rd08-port.sh"
BLOBS = {
    "ipq5332": ("bus=ahb,qmi-chip-id=0,qmi-board-id=18", "ath12k/IPQ5332/hw1.0",
                "484f92688519cc82ffcee66845f361b05f848e8f20e5894b1a0d859cf3aee0f6"),
    "qcn9274": ("bus=pci,qmi-chip-id=0,qmi-board-id=2", "ath12k/QCN9274/hw2.0",
                "4b4357673935bc751af708e98d0e2daf727c01404a172571c571eeb79fd277fc"),
}


def fail(msg):
    print("FAIL: " + msg)
    sys.exit(1)


def load_tool():
    spec = importlib.util.spec_from_file_location("ath12k_board2", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_tool(bd2):
    for radio, (name, _fw, digest) in BLOBS.items():
        raw = (REPO / "openwrt" / "wifi-board" / ("board-xiaomi_be6500-pro." + radio)).read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            fail("%s blob sha256 does not match README.blobs.md" % radio)
        if bd2.is_board2(raw):
            fail("%s blob unexpectedly already has board-2.bin magic" % radio)
        try:
            bd2.lookup(raw, name)
            fail("lookup on a raw BDF must raise (driver: invalid board magic)")
        except ValueError:
            pass

        blob = bd2.build([([name], raw)])
        if blob[:20] != b"QCA-ATH12K-BOARD\x00\x00\x00\x00":
            fail("magic not NUL-terminated and padded to 4 bytes")
        if len(blob) % 4:
            fail("container length not 4-byte aligned")
        if bd2.lookup(blob, name) != raw:
            fail("%s: lookup of %r did not return the raw BDF" % (radio, name))
        for wrong in (name + ",variant=x", name.replace("chip-id=0", "chip-id=1"), name[:-1]):
            if bd2.lookup(blob, wrong) is not None:
                fail("%s: lookup of wrong name %r matched" % (radio, wrong))

    # Several boards / several names per board + optional BD_IE_REGDB, odd sizes.
    a, b, rdb = b"A" * 13, b"B" * 7, b"R" * 19
    blob = bd2.build([(["n1", "n1-alias"], a), (["n2"], b)], regdb_entries=[(["n1"], rdb)])
    if bd2.lookup(blob, "n1") != a or bd2.lookup(blob, "n1-alias") != a or bd2.lookup(blob, "n2") != b:
        fail("multi-entry lookup")
    if bd2.lookup_regdb(blob, "n1") != rdb or bd2.extract_first_regdb(blob) != rdb:
        fail("regdb lookup/extract failed")
    if bd2.lookup_regdb(blob, "n2") is not None:
        fail("regdb matched wrong name")
    if bd2.lookup(blob, "n3") is not None:
        fail("unknown name matched")
    try:
        bd2.lookup(blob[:-8], "n3")
        fail("truncated container must be rejected")
    except ValueError:
        pass
    try:
        bd2.lookup_regdb(blob[:-8], "n1")
        fail("truncated regdb IE must be rejected")
    except ValueError:
        pass


def make_fake_tree(root, bd2):
    make_security_tree(root)  # apply-rd08-port.sh also carries security fixes
    (root / "target/linux/qualcommbe/image").mkdir(parents=True)
    (root / "target/linux/qualcommbe/image/ipq53xx.mk").write_text("# fake\n")
    (root / "target/linux/qualcommbe/dts").mkdir(parents=True)
    src = root / "package/firmware/ipq-wifi/src"
    src.mkdir(parents=True)
    (root / "package/firmware/ipq-wifi/Makefile").write_text(
        "ALLWIFIBOARDS:= \\\n\txiaomi_be6500 \\\n\tother\n"
        "$(eval $(call generate-ipq-wifi-package,xiaomi_be6500,Xiaomi BE6500))\n")
    # gl-be6500 & xiaomi_be6500 reference containers with BD_IE_REGDB, as shipped by the tree.
    fake_regdb = b"REGDB" * 17
    (src / "board-xiaomi_be6500.ipq5332").write_bytes(
        bd2.build([(["bus=ahb,qmi-chip-id=0,qmi-board-id=18"], b"M" * 64)],
                  regdb_entries=[(["bus=ahb,qmi-chip-id=0,qmi-board-id=18"], fake_regdb)]))
    (src / "board-xiaomi_be6500.qcn9274").write_bytes(
        bd2.build([(["bus=pci,qmi-chip-id=0,qmi-board-id=2"], b"N" * 64)],
                  regdb_entries=[(["bus=pci,qmi-chip-id=0,qmi-board-id=2"], fake_regdb)]))
    (src / "board-glinet_gl-be6500.ipq5332").write_bytes(
        bd2.build([(["bus=ahb,qmi-chip-id=0,qmi-board-id=18"], b"G" * 64)]))
    (src / "board-glinet_gl-be6500.qcn9274").write_bytes(
        bd2.build([(["bus=pci,qmi-chip-id=0,qmi-board-id=21"], b"Q" * 64)]))


def check_apply(bd2):
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d) / "wrt"
        make_fake_tree(root, bd2)
        r = subprocess.run(["bash", str(APPLY), str(root)], capture_output=True, text=True)
        if r.returncode != 0:
            fail("apply-rd08-port.sh rc=%d\nSTDOUT:%s\nSTDERR:%s" % (r.returncode, r.stdout, r.stderr))
        if "WARNING" in r.stderr:
            fail("unexpected warning from apply script:\n" + r.stderr)
        for radio, (name, fw_dir, digest) in BLOBS.items():
            raw = (REPO / "openwrt" / "wifi-board" / ("board-xiaomi_be6500-pro." + radio)).read_bytes()
            inst = (root / "package/firmware/ipq-wifi/src" / ("board-xiaomi_be6500-pro." + radio)).read_bytes()
            if not bd2.is_board2(inst):
                fail("%s: ipq-wifi src file is not a board-2.bin container" % radio)
            if bd2.lookup(inst, name) != raw:
                fail("%s: installed board-2.bin does not resolve %r to the stock BDF" % (radio, name))
            if bd2.lookup_regdb(inst, name) != b"REGDB" * 17:
                fail("%s: installed board-2.bin missing BD_IE_REGDB for %r" % (radio, name))
            fallback = root / "files/lib/firmware" / fw_dir / "board.bin"
            if not fallback.is_file() or hashlib.sha256(fallback.read_bytes()).hexdigest() != digest:
                fail("%s: raw board.bin fallback missing or wrong at %s" % (radio, fallback))
        mk = (root / "package/firmware/ipq-wifi/Makefile").read_text()
        if "xiaomi_be6500-pro" not in mk:
            fail("ipq-wifi Makefile not patched")

        # Re-running (CI applies twice, before and after feeds) must be idempotent.
        r = subprocess.run(["bash", str(APPLY), str(root)], capture_output=True, text=True)
        if r.returncode != 0:
            fail("second apply run failed:\n" + r.stderr)

    # Without any BD_IE_REGDB source, apply-rd08-port.sh must fail loudly unless
    # RD08_ALLOW_MISSING_REGDB=1 is explicitly passed.
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d) / "wrt_noregdb"
        make_fake_tree(root, bd2)
        src = root / "package/firmware/ipq-wifi/src"
        for p in ("board-xiaomi_be6500.ipq5332", "board-xiaomi_be6500.qcn9274"):
            (src / p).unlink()
        r = subprocess.run(["bash", str(APPLY), str(root)], capture_output=True, text=True)
        if r.returncode == 0 or "no BD_IE_REGDB source found" not in r.stderr:
            fail("expected apply-rd08-port.sh to fail without regdb source\nRC=%d\nSTDERR:%s"
                 % (r.returncode, r.stderr))
        env = dict(os.environ, RD08_ALLOW_MISSING_REGDB="1")
        r2 = subprocess.run(["bash", str(APPLY), str(root)], env=env, capture_output=True, text=True)
        if r2.returncode != 0:
            fail("expected RD08_ALLOW_MISSING_REGDB=1 override to succeed:\n" + r2.stderr)


def main():
    if shutil.which("bash") is None:
        fail("bash not found")
    bd2 = load_tool()
    check_tool(bd2)
    check_apply(bd2)
    print("test_wifi_board_data: ALL PASSED")


if __name__ == "__main__":
    main()
