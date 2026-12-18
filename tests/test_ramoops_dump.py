#!/usr/bin/env python3
"""Test ramoops-dump DBGC ring buffer parsing (unwrapped and wrapped zones)."""

import os
import struct
import subprocess
import sys
import tempfile

SIG = 0x43474244  # DBGC


def main():
    dumper = sys.argv[1]
    buf = bytearray(256 * 1024)

    # Zone 0 at +0x0: unwrapped (start == size)
    msg0 = b"[    0.000000] Linux 6.18.0-rd08 booting\n"
    struct.pack_into("<III", buf, 0, SIG, len(msg0), len(msg0))
    buf[12:12 + len(msg0)] = msg0

    # Zone 1 at +0x20000: wrapped ring buffer (start < size)
    ring_cap = 32
    oldest = b"TAIL_OLD_LINE\n"   # 14 bytes
    newest = b"HEAD_NEW_LINE_123\n"  # 18 bytes
    # In persistent_ram: payload[start..size-1] is oldest, payload[0..start-1] is newest
    ring_payload = newest + oldest
    assert len(ring_payload) == ring_cap
    start = len(newest)
    struct.pack_into("<III", buf, 0x20000, SIG, start, ring_cap)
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
        print("test_ramoops_dump: ALL PASSED")
    finally:
        os.unlink(tf_path)


if __name__ == "__main__":
    main()
