#!/usr/bin/env python3
"""
Verify freestanding .ko ELF64 AArch64 ABI compatibility with Xiaomi BE6500 Pro (RD08)
stock Linux 5.4.213 kernel (verified from /lib/modules/5.4.213/bootconfig.ko & fuse.ko).
"""

import struct
import sys

EM_AARCH64 = 183
ET_REL = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4

# Supported relocation types in Linux 5.4.213 arch/arm64/kernel/module.c
SUPPORTED_AARCH64_RELOCS = {
    0,    # R_AARCH64_NONE
    257,  # R_AARCH64_ABS64
    258,  # R_AARCH64_ABS32
    259,  # R_AARCH64_ABS16
    260,  # R_AARCH64_PREL64
    261,  # R_AARCH64_PREL32
    262,  # R_AARCH64_PREL16
    263,  # R_AARCH64_MOVW_UABS_G0
    264,  # R_AARCH64_MOVW_UABS_G0_NC
    265,  # R_AARCH64_MOVW_UABS_G1
    266,  # R_AARCH64_MOVW_UABS_G1_NC
    267,  # R_AARCH64_MOVW_UABS_G2
    268,  # R_AARCH64_MOVW_UABS_G2_NC
    269,  # R_AARCH64_MOVW_UABS_G3
    270,  # R_AARCH64_MOVW_SABS_G0
    271,  # R_AARCH64_MOVW_SABS_G1
    272,  # R_AARCH64_MOVW_SABS_G2
    273,  # R_AARCH64_LD_PREL_LO19
    274,  # R_AARCH64_ADR_PREL_LO21
    275,  # R_AARCH64_ADR_PREL_PG_HI21
    276,  # R_AARCH64_ADR_PREL_PG_HI21_NC
    277,  # R_AARCH64_ADD_ABS_LO12_NC
    278,  # R_AARCH64_LDST8_ABS_LO12_NC
    280,  # R_AARCH64_TSTBR14
    281,  # R_AARCH64_CONDBR19
    282,  # R_AARCH64_JUMP26
    283,  # R_AARCH64_CALL26
    284,  # R_AARCH64_LDST16_ABS_LO12_NC
    285,  # R_AARCH64_LDST32_ABS_LO12_NC
    286,  # R_AARCH64_LDST64_ABS_LO12_NC
    299,  # R_AARCH64_LDST128_ABS_LO12_NC
}

# Verified exported/available symbols on stock Linux 5.4.213
ALLOWED_UNDEF_SYMS = {
    "printk",
    "__kmalloc",
    "kfree",
    "__get_free_pages",
    "free_pages",
    "__arch_copy_from_user",
    "__arch_copy_to_user",
    "misc_register",
    "misc_deregister",
    "kallsyms_lookup_name",
    "__cpu_online_mask",
    "memcpy",
    "memset",
}


def cstr(blob: bytes, off: int) -> str:
    end = blob.find(b"\x00", off)
    if end == -1:
        end = len(blob)
    return blob[off:end].decode("utf-8", errors="replace")


def verify_ko(path: str, expected_modname: str) -> None:
    data = open(path, "rb").read()
    assert data[:4] == b"\x7fELF", f"{path}: not ELF"
    assert data[4] == 2 and data[5] == 1, f"{path}: not ELF64 little-endian"

    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    assert e_type == ET_REL, f"{path}: expected ET_REL, got {e_type}"
    assert e_machine == EM_AARCH64, f"{path}: expected EM_AARCH64, got {e_machine}"

    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]

    secs = {}
    all_secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_align, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, off
        )
        name = cstr(data, shstr_off + sh_name)
        entry = {
            "idx": i,
            "name": name,
            "type": sh_type,
            "flags": sh_flags,
            "offset": sh_offset,
            "size": sh_size,
            "link": sh_link,
            "info": sh_info,
        }
        secs[name] = entry
        all_secs.append(entry)

    assert "__versions" not in secs, f"{path}: unexpected __versions section (CONFIG_MODVERSIONS=n)"
    assert ".gnu.linkonce.this_module" in secs, f"{path}: missing .gnu.linkonce.this_module"
    assert ".modinfo" in secs, f"{path}: missing .modinfo"

    tm = secs[".gnu.linkonce.this_module"]
    assert tm["size"] == 0x300, f"{path}: .gnu.linkonce.this_module size {tm['size']:#x} != 0x300"
    tm_bytes = data[tm["offset"]:tm["offset"] + tm["size"]]
    mod_name_bytes = tm_bytes[0x18:0x18 + 56].split(b"\x00", 1)[0].decode()
    assert mod_name_bytes == expected_modname, f"{path}: this_module name={mod_name_bytes!r} != {expected_modname!r}"

    modinfo = secs[".modinfo"]
    mi_entries = [
        x.decode("utf-8", errors="replace")
        for x in data[modinfo["offset"]:modinfo["offset"] + modinfo["size"]].split(b"\x00")
        if x
    ]
    assert "vermagic=5.4.213 SMP preempt mod_unload aarch64" in mi_entries, f"{path}: bad vermagic in {mi_entries}"
    assert "license=GPL" in mi_entries, f"{path}: missing license=GPL in {mi_entries}"
    assert f"name={expected_modname}" in mi_entries, f"{path}: missing name={expected_modname} in {mi_entries}"

    sym_sec = secs[".symtab"]
    str_sec = secs[".strtab"]
    sym_blob = data[sym_sec["offset"]:sym_sec["offset"] + sym_sec["size"]]
    str_blob = data[str_sec["offset"]:str_sec["offset"] + str_sec["size"]]

    syms = []
    undef_syms = []
    for i in range(0, len(sym_blob), 24):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", sym_blob, i)
        sname = cstr(str_blob, st_name) if st_name else ""
        syms.append((sname, st_shndx, st_value))
        if i > 0 and st_shndx == 0 and sname:
            undef_syms.append(sname)

    bad_undefs = set(undef_syms) - ALLOWED_UNDEF_SYMS
    assert not bad_undefs, f"{path}: unexpected undefined symbols: {sorted(bad_undefs)}"

    # Check .rela.gnu.linkonce.this_module relocs
    rela_tm = secs.get(".rela.gnu.linkonce.this_module")
    assert rela_tm is not None, f"{path}: missing .rela.gnu.linkonce.this_module"
    tm_relocs = {}
    for r in range(0, rela_tm["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, rela_tm["offset"] + r)
        sym_idx = r_info >> 32
        rtype = r_info & 0xffffffff
        assert rtype in SUPPORTED_AARCH64_RELOCS, f"{path}: unsupported reloc {rtype}"
        tm_relocs[r_off] = syms[sym_idx][0]
    assert tm_relocs == {0x150: "init_module", 0x2c0: "cleanup_module"}, (
        f"{path}: unexpected this_module relocs: {tm_relocs}"
    )

    # Check ALL relocation types across all RELA sections
    reloc_types_seen = set()
    for sec in all_secs:
        if sec["type"] != SHT_RELA:
            continue
        for r in range(0, sec["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", data, sec["offset"] + r)
            rtype = r_info & 0xffffffff
            reloc_types_seen.add(rtype)
            assert rtype in SUPPORTED_AARCH64_RELOCS, (
                f"{path}: unsupported ARM64 reloc {rtype} in {sec['name']} at {r_off:#x}"
            )

    print(
        f"OK {path}: name={expected_modname} this_module=0x300 "
        f"undef={sorted(set(undef_syms))} relocs={sorted(reloc_types_seen)}"
    )


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <module.ko> <expected_name>", file=sys.stderr)
        sys.exit(2)
    verify_ko(sys.argv[1], sys.argv[2])
