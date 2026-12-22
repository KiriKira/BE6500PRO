#!/usr/bin/env python3
"""Offline tests for openwrt/security/security-fixes.py.

Covers: carrying every fix onto a tree that lacks them, idempotency (CI applies
twice), retiring once the tree caught up, and failing loudly on a stale tree or image.
"""
import pathlib
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
TOOL = REPO / "openwrt" / "security" / "security-fixes.py"
PATCHES = REPO / "openwrt" / "security" / "patches"

REVERT = ('Subject: [PATCH] Revert "Do prune_association only after the STA is\n'
          ' authorized"\n')

# package -> Makefile variables, as in the owrt tree of 2026-12-22 (lacks the fixes)
STALE = {
    "package/system/procd": {"PKG_SOURCE_DATE": "2026-12-09", "PKG_SOURCE_VERSION": "bcbe", "PKG_MIRROR_HASH": "a528"},
    "package/network/utils/iwinfo": {"PKG_SOURCE_DATE": "2026-12-08", "PKG_SOURCE_VERSION": "1bf5", "PKG_MIRROR_HASH": "5f26"},
    "package/system/ca-certificates": {"PKG_VERSION": "20260816", "PKG_RELEASE": "2", "PKG_HASH": "d939"},
    "package/network/services/dnsmasq": {"PKG_UPSTREAM_VERSION": "2.93"},
    "package/libs/ustream-ssl": {"PKG_SOURCE_DATE": "2026-07-08"},
    "package/network/services/hostapd": {"PKG_SOURCE_DATE": "2026-11-06"},
    "package/network/services/uhttpd": {"PKG_SOURCE_DATE": "2026-11-05"},
    "package/network/services/odhcpd": {"PKG_SOURCE_DATE": "2026-12-18"},
    "package/network/services/dropbear": {"PKG_VERSION": "2026.95"},
    "package/system/rpcd": {"PKG_SOURCE_DATE": "2026-10-28"},
    "package/libs/libubox": {"PKG_SOURCE_DATE": "2026-11-27"},
    "package/libs/openssl": {"PKG_VERSION": "3.5.10"},
}
# The same tree once upstream caught up.
CAUGHT_UP = {
    "package/system/procd": {"PKG_SOURCE_DATE": "2027-01-02"},
    "package/network/utils/iwinfo": {"PKG_SOURCE_DATE": "2026-12-16"},
    "package/system/ca-certificates": {"PKG_VERSION": "20270110"},
    "package/network/services/dnsmasq": {"PKG_UPSTREAM_VERSION": "2.94"},
    "package/libs/ustream-ssl": {"PKG_SOURCE_DATE": "2026-12-16"},
}

IMAGE = {
    "uhttpd": "2026.11.05~93b05e0b-r2", "uhttpd-mod-ubus": "2026.11.05~93b05e0b-r2",
    "procd": "2026.12.14~e9c33ebe-r1", "libiwinfo20230701": "2026.12.16~fddb8642-r1",
    "libiwinfo-data": "2026.12.16~fddb8642-r1", "ca-bundle": "20261130-r1",
    "odhcpd-ipv6only": "2026.12.18~751c0aeb-r1", "dropbear": "2026.95-r1",
    "rpcd": "2026.10.28~469d7852-r1", "cgi-io": "2026.07.21~31cb3c89-r1",
    "libopenssl3": "3.5.10-r1", "dnsmasq-full": "2.93-r21",
}


def fail(msg):
    print("FAIL: " + msg)
    sys.exit(1)


def make_tree(root, caught_up=False):
    """Minimal package/ tree; also used by test_wifi_board_data.py."""
    for pkg, fields in STALE.items():
        fields = dict(fields, **(CAUGHT_UP.get(pkg, {}) if caught_up else {}))
        d = root / pkg
        (d / "patches").mkdir(parents=True)
        (d / "Makefile").write_text("".join("%s:=%s\n" % kv for kv in fields.items()))
    if not caught_up:
        (root / "package/network/services/hostapd/patches/050-Fix-OpenWrt-13156.patch").write_text(REVERT)


def run(mode, target):
    return subprocess.run([sys.executable, str(TOOL), mode, str(target)], capture_output=True, text=True)


def snapshot(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def expect(r, ok, what, needle=""):
    if (r.returncode == 0) != ok or needle not in r.stderr:
        fail("%s: rc=%d\nSTDOUT:%s\nSTDERR:%s" % (what, r.returncode, r.stdout, r.stderr))


def check_tree(tmp):
    root = tmp / "stale"
    make_tree(root)
    r = run("check", root)
    expect(r, False, "check must reject a tree without the fixes")
    for name in ("procd", "iwinfo", "ca-certificates", "dnsmasq", "ustream-ssl", "hostapd"):
        if name not in r.stderr:
            fail("check does not report %s:\n%s" % (name, r.stderr))

    expect(run("apply", root), True, "apply")
    expect(run("check", root), True, "check after apply")
    for sub, pkg in (("dnsmasq", "network/services/dnsmasq"), ("ustream-ssl", "libs/ustream-ssl"),
                     ("hostapd", "network/services/hostapd")):
        for src in (PATCHES / sub).glob("*.patch"):
            if (root / "package" / pkg / "patches" / src.name).read_bytes() != src.read_bytes():
                fail("%s not installed" % src.name)
    if "PKG_SOURCE_VERSION:=e9c33ebee813" not in (root / "package/system/procd/Makefile").read_text():
        fail("procd not bumped")

    before = snapshot(root)
    expect(run("apply", root), True, "second apply")
    if snapshot(root) != before:
        fail("second apply changed the tree")

    # The tree drops its revert: our patch would no longer apply and must go too.
    (root / "package/network/services/hostapd/patches/050-Fix-OpenWrt-13156.patch").unlink()
    expect(run("apply", root), True, "apply after the revert is gone")
    if list((root / "package/network/services/hostapd/patches").iterdir()):
        fail("obsolete hostapd patch left behind")

    root = tmp / "caught_up"
    make_tree(root, caught_up=True)
    before = snapshot(root)
    expect(run("apply", root), True, "apply on a tree that caught up")
    if snapshot(root) != before:
        fail("a tree that caught up must stay untouched")

    # Rolled-back tree: the uhttpd RCE fix is only version-gated, never carried.
    mk = root / "package/network/services/uhttpd/Makefile"
    mk.write_text("PKG_SOURCE_DATE:=2026-10-19\n")
    expect(run("apply", root), False, "old uhttpd must fail", "uhttpd")
    mk.unlink()
    expect(run("apply", root), False, "missing package must fail", "layout changed")


def check_image(tmp):
    db = tmp / "installed"

    def write(pkgs):
        db.write_text("".join("P:%s\nV:%s\n\n" % kv for kv in pkgs.items()))
        return run("check-image", db)

    expect(write(IMAGE), True, "fixed image")
    expect(write(dict(IMAGE, procd="2026.12.09~bcbe3eda-r1")), False, "old procd in image", "procd")
    expect(write(dict(IMAGE, uhttpd="2026.10.19~ca796d7a-r9")), False, "old uhttpd in image", "uhttpd")
    expect(write({k: v for k, v in IMAGE.items() if k != "uhttpd"}), False, "package gone", "uhttpd: not installed")
    db.unlink()
    expect(run("check-image", db), False, "missing db must fail")


def main():
    with tempfile.TemporaryDirectory() as d:
        check_tree(pathlib.Path(d))
        check_image(pathlib.Path(d))
    print("test_security_fixes: ALL PASSED")


if __name__ == "__main__":
    main()
