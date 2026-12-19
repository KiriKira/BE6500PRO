#!/usr/bin/env python3
"""Build and inspect ath12k board-2.bin containers (Python stdlib only).

ath12k loads <fw-dir>/board-2.bin and looks the board data up by name, e.g.
"bus=ahb,qmi-chip-id=0,qmi-board-id=18". A raw Qualcomm bdwlan.bXX BDF (what
the stock RD08 firmware ships) is NOT such a container: installed as
board-2.bin, ath12k rejects it ("found invalid board magic") and, unless a
board.bin exists, the radio never comes up.

This tool wraps raw BDFs into the layout ath12k_core_fetch_board_data_api_n()
parses (the same layout qca-swiss-army-knife's ath12k-bdencoder writes):

    "QCA-ATH12K-BOARD\\0"                       padded to 4 bytes
    IE  { le32 id=0 (BOARD), le32 len, payload padded to 4 }, one per board:
        sub-IE { le32 id=0 (NAME), le32 strlen(name), name padded to 4 } ...
        sub-IE { le32 id=1 (DATA), le32 len(bdf),     bdf  padded to 4 }

`lookup` re-implements the driver's search loop, including its length checks,
so a successful lookup here is what the kernel will see.

Usage:
    ath12k-board2.py build -o OUT --bdf RAW.bin --name NAME [--name NAME ...]
    ath12k-board2.py list FILE
    ath12k-board2.py lookup FILE NAME
    ath12k-board2.py is-board2 FILE
"""
import argparse
import hashlib
import struct
import sys

MAGIC = b"QCA-ATH12K-BOARD\x00"  # strlen + 1: the driver compares the NUL too
BD_IE_BOARD = 0
BD_IE_REGDB = 1
BD_IE_BOARD_NAME = 0
BD_IE_BOARD_DATA = 1
IE_HDR = 8  # sizeof(struct ath12k_fw_ie): le32 id + le32 len


def _align4(n):
    return (n + 3) & ~3


def _pad4(b):
    return b + b"\x00" * (_align4(len(b)) - len(b))


def _ie(ie_id, payload):
    return struct.pack("<II", ie_id, len(payload)) + _pad4(payload)


def build(entries, regdb_entries=None):
    """entries: iterable of (names, data) for BD_IE_BOARD.
    regdb_entries: optional iterable of (names, data) for BD_IE_REGDB.
    Returns the board-2.bin bytes.
    """
    out = _pad4(MAGIC)
    for ie_id, group in ((BD_IE_BOARD, entries), (BD_IE_REGDB, regdb_entries or [])):
        for names, data in group:
            if not names:
                raise ValueError("every board entry needs at least one name")
            if not data:
                raise ValueError("empty board data")
            sub = b""
            for name in names:
                raw = name.encode("ascii")
                if not raw or b"\x00" in raw:
                    raise ValueError("invalid board name %r" % name)
                sub += _ie(BD_IE_BOARD_NAME, raw)
            sub += _ie(BD_IE_BOARD_DATA, bytes(data))
            out += _ie(ie_id, sub)
    return out


def is_board2(blob):
    return blob[: len(MAGIC)] == MAGIC


def _top_level_ies(blob):
    """Yield (ie_id, payload) exactly as the driver walks the container."""
    if not is_board2(blob):
        raise ValueError("invalid board magic (raw BDF, not a board-2.bin container)")
    pos = _align4(len(MAGIC))
    length = len(blob) - pos
    while length > IE_HDR:
        ie_id, ie_len = struct.unpack_from("<II", blob, pos)
        length -= IE_HDR
        pos += IE_HDR
        if length < _align4(ie_len):
            raise ValueError("invalid IE length %d at offset 0x%x" % (ie_len, pos - IE_HDR))
        yield ie_id, blob[pos : pos + ie_len]
        pos += _align4(ie_len)
        length -= _align4(ie_len)


def _board_sub_ies(payload):
    pos = 0
    length = len(payload)
    while length > IE_HDR:
        sub_id, sub_len = struct.unpack_from("<II", payload, pos)
        length -= IE_HDR
        pos += IE_HDR
        if length < _align4(sub_len):
            raise ValueError("invalid board sub-IE length %d" % sub_len)
        yield sub_id, payload[pos : pos + sub_len]
        pos += _align4(sub_len)
        length -= _align4(sub_len)


def entries(blob):
    """Return [(names, data_or_None)] for every BOARD IE."""
    result = []
    for ie_id, payload in _top_level_ies(blob):
        if ie_id != BD_IE_BOARD:
            continue
        names, data = [], None
        for sub_id, sub in _board_sub_ies(payload):
            if sub_id == BD_IE_BOARD_NAME:
                names.append(sub.decode("ascii", "replace"))
            elif sub_id == BD_IE_BOARD_DATA and data is None:
                data = sub
        result.append((names, data))
    return result


def lookup_ie(blob, boardname, want_ie_id):
    """Mirror ath12k_core_fetch_board_data_api_n() + parse_bd_ie_board()."""
    want = boardname.encode("ascii")
    for ie_id, payload in _top_level_ies(blob):
        if ie_id != want_ie_id:
            continue
        name_match = False
        for sub_id, sub in _board_sub_ies(payload):
            if sub_id == BD_IE_BOARD_NAME:
                if len(sub) == len(want) and sub == want:
                    name_match = True
            elif sub_id == BD_IE_BOARD_DATA:
                if name_match:
                    return sub
        # -ENOENT for this IE: the driver moves on to the next one
    return None


def lookup(blob, boardname):
    return lookup_ie(blob, boardname, BD_IE_BOARD)


def lookup_regdb(blob, boardname):
    return lookup_ie(blob, boardname, BD_IE_REGDB)


def extract_first_regdb(blob):
    """Return the first BD_IE_REGDB data payload in a board-2.bin container, or None."""
    for ie_id, payload in _top_level_ies(blob):
        if ie_id != BD_IE_REGDB:
            continue
        for sub_id, sub in _board_sub_ies(payload):
            if sub_id == BD_IE_BOARD_DATA:
                return sub
    return None


def _read(path):
    with open(path, "rb") as f:
        return f.read()


def main(argv=None):
    p = argparse.ArgumentParser(description="ath12k board-2.bin builder/inspector")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="wrap one raw BDF (and optional regdb) into a board-2.bin")
    b.add_argument("-o", "--output", required=True)
    b.add_argument("--bdf", required=True, help="raw bdwlan BDF")
    b.add_argument("--regdb", default=None, help="optional raw regdb.bin to pack as BD_IE_REGDB")
    b.add_argument("--name", action="append", required=True,
                   help="board name the driver will look up (repeatable)")
    ls = sub.add_parser("list", help="print board names / sizes / sha256")
    ls.add_argument("file")
    lk = sub.add_parser("lookup", help="exit 0 if the driver would find NAME")
    lk.add_argument("file")
    lk.add_argument("name")
    lkr = sub.add_parser("lookup-regdb", help="exit 0 if the driver would find REGDB for NAME")
    lkr.add_argument("file")
    lkr.add_argument("name")
    er = sub.add_parser("extract-regdb", help="extract the first BD_IE_REGDB payload to OUT")
    er.add_argument("file")
    er.add_argument("-o", "--output", required=True)
    ib = sub.add_parser("is-board2", help="exit 0 if FILE has the board-2.bin magic")
    ib.add_argument("file")
    a = p.parse_args(argv)

    try:
        if a.cmd == "build":
            raw = _read(a.bdf)
            if is_board2(raw):
                raise ValueError("%s is already a board-2.bin container" % a.bdf)
            regdb_entries = None
            raw_regdb = None
            if a.regdb:
                raw_regdb = _read(a.regdb)
                regdb_entries = [(a.name, raw_regdb)]
            blob = build([(a.name, raw)], regdb_entries=regdb_entries)
            for name in a.name:
                if lookup(blob, name) != raw:
                    raise ValueError("self-check failed for %r" % name)
                if raw_regdb is not None and lookup_regdb(blob, name) != raw_regdb:
                    raise ValueError("regdb self-check failed for %r" % name)
            with open(a.output, "wb") as f:
                f.write(blob)
            return 0
        if a.cmd == "is-board2":
            return 0 if is_board2(_read(a.file)) else 1
        blob = _read(a.file)
        if a.cmd == "list":
            for names, data in entries(blob):
                digest = hashlib.sha256(data).hexdigest() if data is not None else "-"
                size = len(data) if data is not None else 0
                for name in names or ["(unnamed)"]:
                    print("%s\t%d\t%s" % (name, size, digest))
            return 0
        if a.cmd == "lookup":
            data = lookup(blob, a.name)
            if data is None:
                return 1
            print("%d\t%s" % (len(data), hashlib.sha256(data).hexdigest()))
            return 0
        if a.cmd == "lookup-regdb":
            data = lookup_regdb(blob, a.name)
            if data is None:
                return 1
            print("%d\t%s" % (len(data), hashlib.sha256(data).hexdigest()))
            return 0
        if a.cmd == "extract-regdb":
            data = extract_first_regdb(blob)
            if data is None:
                return 1
            with open(a.output, "wb") as f:
                f.write(data)
            return 0
    except (OSError, ValueError, struct.error) as e:
        print("ath12k-board2: ERROR: %s" % e, file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
