#!/usr/bin/env python3
"""Offline test for scripts/seed-stock-config.sh.

A stock setup that lacks one item (one band, non-PPPoE WAN, no root hash) must
only skip that item: the script used to abort under `set -e` at the first
missing band and write nothing at all.
"""
import os
import pathlib
import stat
import subprocess
import sys
import tempfile

UCI_STUB = r"""#!/bin/sh
# uci stub backed by "$UCI_DATA" (key=value lines; section types as wireless.x=wifi-iface)
[ "$1" = "-q" ] && shift
case "$1" in
	show)
		grep "^$2\." "$UCI_DATA" || true
		exit 0 ;;
	get)
		line="$(grep -F "$2=" "$UCI_DATA" | grep "^$2=" | head -n 1)"
		[ -n "$line" ] || exit 1
		printf '%s\n' "${line#*=}"
		exit 0 ;;
esac
exit 1
"""

FULL = """wireless.wifi0=wifi-device
wireless.wifi0.country=CN
wireless.wifi1=wifi-device
wireless.ap2g=wifi-iface
wireless.ap2g.device=wifi0
wireless.ap2g.network=lan
wireless.ap2g.mode=ap
wireless.ap2g.ssid=Home-2G
wireless.ap2g.key=secret2g
wireless.ap5g=wifi-iface
wireless.ap5g.device=wifi1
wireless.ap5g.network=lan
wireless.ap5g.mode=ap
wireless.ap5g.ssid=Home-5G
wireless.ap5g.key=secret5g
wireless.ap5g.sae=1
network.wan.proto=pppoe
network.wan.username=user
network.wan.password=pass
"""

# Only 5G configured, DHCP WAN, locked root account.
PARTIAL = """wireless.wifi1=wifi-device
wireless.ap5g=wifi-iface
wireless.ap5g.device=wifi1
wireless.ap5g.network=lan
wireless.ap5g.mode=ap
wireless.ap5g.ssid=Home-5G
wireless.ap5g.key=secret5g
network.wan.proto=dhcp
"""


def run(script, tmp, uci_data, shadow):
    root = tmp / "owrt"
    stub = tmp / "uci"
    stub.write_text(UCI_STUB)
    stub.chmod(0o755)
    data = tmp / "uci.data"
    data.write_text(uci_data)
    sh = tmp / "shadow"
    sh.write_text(shadow)
    env = dict(os.environ, OWRT_ROOT=str(root), STOCK_SHADOW=str(sh), UCI_BIN=str(stub),
               UCI_DATA=str(data), SKIP_DF_CHECK="1")
    r = subprocess.run(["sh", script], env=env, capture_output=True, text=True)
    return r, root / "data" / "seed", root / "upper" / "etc"


def fail(msg, r=None):
    print("FAIL: " + msg)
    if r is not None:
        print("STDOUT:", r.stdout, "\nSTDERR:", r.stderr)
    sys.exit(1)


def main():
    if len(sys.argv) != 2:
        print("usage: test_seed_config.py <seed-stock-config.sh>")
        sys.exit(2)
    script = sys.argv[1]

    with tempfile.TemporaryDirectory() as d:
        r, seed, upper = run(script, pathlib.Path(d), FULL, "root:$1$abc$hash:19000:0:99999:7:::\n")
        if r.returncode != 0 or "completed cleanly" not in r.stdout:
            fail("full config should seed cleanly", r)
        for f in ("wifi2g_ssid", "wifi2g_key", "wifi5g_ssid", "wifi5g_enc", "wan_user", "wan_pass", "root_hash"):
            p = seed / f
            if not p.is_file():
                fail("missing seed file " + f, r)
            if stat.S_IMODE(p.stat().st_mode) != 0o600:
                fail("seed file %s not chmod 600" % f, r)
        if (seed / "wifi5g_enc").read_text().strip() != "sae-mixed":
            fail("sae=1 should seed sae-mixed", r)

    with tempfile.TemporaryDirectory() as d:
        r, seed, upper = run(script, pathlib.Path(d), PARTIAL, "root:!:19000:0:99999:7:::\n")
        if r.returncode != 0:
            fail("partial config must not abort (set -e regression)", r)
        if "skipped item(s): wifi2g root_shadow" not in r.stdout:
            fail("skip summary missing or wrong", r)
        if not (seed / "wifi5g_ssid").is_file():
            fail("5G seed must still be written when 2G is missing", r)
        if (seed / "wifi2g_ssid").exists() or (seed / "root_hash").exists():
            fail("skipped items must not leave seed files", r)
        if not (upper / "rd08-apply-stock-wifi.sh").is_file():
            fail("overlay apply script must still be installed", r)
        if not (upper / "uci-defaults" / "99z-rd08-import-stock").is_file():
            fail("uci-defaults importer must still be installed", r)

    print("test_seed_config: ALL PASSED")


if __name__ == "__main__":
    main()
