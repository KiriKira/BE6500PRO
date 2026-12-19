#!/usr/bin/env python3
"""Run the rd08_kexec.ko staging-state harness (tests/kmod_harness) under qemu.

The module source is compiled unchanged as a static aarch64 userspace program
with a mock ABI header and run under qemu-aarch64 (or natively on an aarch64
host). It covers SET_BOOT / ADD_SEGMENT / RESET / STATUS, segment alignment,
poisoning after a partial ADD_SEGMENT, the EXEC refusal guard and the WDT
bark/bite sanitiser.

usage: test_kmod_state.py <aarch64-gcc>

Without qemu-aarch64 on a non-aarch64 host the test is skipped, unless
RD08_REQUIRE_KMOD_HARNESS=1 (CI sets it) turns that into a failure.
"""

import os
import pathlib
import platform
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent


def static_checks() -> None:
    src = (REPO / "kmod" / "rd08_kexec.c").read_text(encoding="utf-8")
    body = src[src.index("static long handle_exec(void)"):]
    body = body[:body.index("\n}\n")]
    # The harness cannot reach the arm path of EXEC; pin the call order here.
    assert "sanitize_wdt_ticks(&orig_bark, &orig_bite);" in body, \
        "EXEC must sanitise the stock WDT bark/bite before re-arming"
    assert body.index("sanitize_wdt_ticks(") < body.index("arm_kpss_watchdog_mapped("), \
        "sanitize_wdt_ticks must run before the first WDT arm"
    assert body.index("g_kexec.poisoned") < body.index("map_kpss_watchdog()"), \
        "EXEC must refuse a poisoned state before touching hardware"


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    cc = sys.argv[1]
    static_checks()

    runner = []
    if platform.machine() not in ("aarch64", "arm64"):
        qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
        if not qemu:
            msg = "qemu-aarch64 not found (apt install qemu-user)"
            if os.environ.get("RD08_REQUIRE_KMOD_HARNESS") == "1":
                print(f"FAIL: {msg}")
                return 1
            print(f"SKIP: kmod state harness: {msg}; static checks passed")
            return 0
        runner = [qemu]

    with tempfile.TemporaryDirectory() as tmp:
        exe = pathlib.Path(tmp) / "kmod-harness"
        subprocess.run(
            [cc, "-static", "-O1", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
             "-Wno-unused-function", "-o", str(exe),
             str(REPO / "tests" / "kmod_harness" / "harness.c")],
            check=True)
        res = subprocess.run(runner + [str(exe)], capture_output=True, text=True, timeout=120)
    sys.stdout.write(res.stdout)
    if res.returncode != 0:
        sys.stderr.write(res.stderr)
        print(f"kmod state harness failed (rc={res.returncode})")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
