#!/usr/bin/env python3
"""Test ramoops-dump DBGC ring buffer parsing and RD8T kexec Flight Recorder trace."""

import os
import struct
import subprocess
import sys
import tempfile

SIG_DBGC = 0x43474244  # "DBGC"
MAGIC_RD8T = 0x54384452  # "RD8T"


def test_dbgc_zones(dumper: str) -> None:
    buf = bytearray(256 * 1024)

    # Zone 0 at +0x0: unwrapped (start == size)
    msg0 = b"[    0.000000] Linux 6.18.0-rd08 booting\n"
    struct.pack_into("<III", buf, 0, SIG_DBGC, len(msg0), len(msg0))
    buf[12:12 + len(msg0)] = msg0

    # Zone 1 at +0x20000: wrapped ring buffer (start < size)
    ring_cap = 32
    oldest = b"TAIL_OLD_LINE\n"   # 14 bytes
    newest = b"HEAD_NEW_LINE_123\n"  # 18 bytes
    ring_payload = newest + oldest
    assert len(ring_payload) == ring_cap
    start = len(newest)
    struct.pack_into("<III", buf, 0x20000, SIG_DBGC, start, ring_cap)
    buf[0x20000 + 12:0x20000 + 12 + ring_cap] = ring_payload

    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(buf)
        tf_path = tf.name

    try:
        res = subprocess.run(
            [dumper, "--file", tf_path, "--size", str(len(buf))],
            check=True,
            capture_output=True,
            text=True,
        )
        out = res.stdout
        assert "Linux 6.18.0-rd08 booting" in out, out
        assert "TAIL_OLD_LINE\nHEAD_NEW_LINE_123" in out, out
    finally:
        os.unlink(tf_path)


def test_flight_recorder(dumper: str) -> None:
    # 1. Test --write-canary and --dump-trace round-trip
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(b"\x00" * 4096)
        tf_path = tf.name

    try:
        subprocess.run(
            [dumper, "--file", tf_path, "--write-canary", "1700123456"],
            check=True,
            capture_output=True,
            text=True,
        )
        res = subprocess.run(
            [dumper, "--file", tf_path, "--dump-trace"],
            check=True,
            capture_output=True,
            text=True,
        )
        assert "magic        : 0x54384452 (RD8T)" in res.stdout, res.stdout
        assert "stage        : 0 -> CANARY" in res.stdout, res.stdout
        assert "canary_ts    : 1700123456" in res.stdout, res.stdout

        # 2. Test Stage 9 trace with valid ARM64 Image & DTB magic
        trace_buf = bytearray(4096)
        # struct rd08_kexec_trace (<IIIIQQQQQQQQIIQ = 96 bytes)
        struct.pack_into(
            "<IIIIQQQQQQQQIIQ",
            trace_buf,
            0,
            MAGIC_RD8T,
            9,               # RD08_STAGE_TRAMP_JUMPING
            4200,            # nr_pages
            1,               # current_el
            0x58000000,      # entry_pa
            0x5c000000,      # dtb_pa
            0x61000000,      # tramp_pa
            0x61002000,      # pgd_pa
            0x30d00800,      # sctlr_el1
            0x00000019,      # tcr_el1
            17203200,        # bytes_copied
            0x1400000000000000,
            0x644D5241,      # "ARMd"
            0xEDFE0DD0,      # FDT BE magic stored LE
            0x1122334455667788,  # unique per-EXEC attempt_id
        )
        with open(tf_path, "wb") as f:
            f.write(trace_buf)

        res2 = subprocess.run(
            [dumper, "--file", tf_path, "--dump-trace"],
            check=True,
            capture_output=True,
            text=True,
        )
        assert "stage        : 9 -> TRAMP_JUMPING" in res2.stdout, res2.stdout
        assert "bytes_copied : 17203200" in res2.stdout, res2.stdout
        assert "attempt_id   : 0x1122334455667788" in res2.stdout, res2.stdout
        assert "entered Linux 6.18" in res2.stdout, res2.stdout
    finally:
        os.unlink(tf_path)


def main() -> None:
    dumper = sys.argv[1]
    test_dbgc_zones(dumper)
    test_flight_recorder(dumper)
    print("test_ramoops_dump: ALL PASSED")


if __name__ == "__main__":
    main()
