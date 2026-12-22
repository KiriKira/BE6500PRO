#!/usr/bin/env python3
"""Security fixes for the VIKINGYFY/immortalwrt (owrt) tree the RD08 image is built from.

  security-fixes.py apply <tree>              carry fixes the tree does not have yet
  security-fixes.py check <tree>              fail unless every fix below is in the tree
  security-fixes.py check-image <installed>   fail unless the built rootfs has the fixed
                                              versions (<root>/lib/apk/db/installed)

"apply" is idempotent and retires itself: once the tree ships a fix, the entry is
skipped. When the tree changed in a way this file does not expect, it exits non-zero
instead of building an image that silently lacks a fix. See README.md next to this file.
"""
import pathlib
import re
import shutil
import sys

PATCHES = pathlib.Path(__file__).resolve().parent / "patches"

# Source bumps, values copied from openwrt/openwrt main. Keyed by the date/version
# that carries the fix; a tree at or past it is left alone.
BUMPS = {
    "package/system/procd": {
        "PKG_SOURCE_DATE": "2026-12-14",
        "PKG_SOURCE_VERSION": "e9c33ebee813ec41021537ec912969db541d8665",
        "PKG_MIRROR_HASH": "eb1b534665a549cb9b7c5075bb70040733daaa3079d8e17076e76b20d90425ba",
    },
    "package/network/utils/iwinfo": {
        "PKG_SOURCE_DATE": "2026-12-16",
        "PKG_SOURCE_VERSION": "fddb86425d7ac61b7366a43236647ab7756768cc",
        "PKG_MIRROR_HASH": "9ceaf9c84fe8fe7baae2ec0e751f9d6bc94e0f3520faae80e2ade1da13bceae9",
    },
    "package/system/ca-certificates": {
        "PKG_VERSION": "20261130",
        "PKG_RELEASE": "1",
        "PKG_HASH": "d469c8dd18e7a86ea8eb2a6ec15b7febdcc7aaf97793dcb63b4ceecb3e9a6e20",
    },
}

DNSMASQ = "package/network/services/dnsmasq"
USTREAM = "package/libs/ustream-ssl"
HOSTAPD = "package/network/services/hostapd"

# The dnsmasq backports are for exactly this release; a newer one contains them.
DNSMASQ_VERSION = "2.93"
USTREAM_FIXED = "2026-12-16~56be6cb"
# Marker line of the ustream-ssl fix, to recognise it under another file name.
USTREAM_SUBJECT = "do not send pending data to a peer rejected"
# The tree's revert of hostap e978072baaca, which our hostapd patch undoes.
HOSTAPD_REVERT_SUBJECT = 'Revert "Do prune_association only after the STA is'

# Fixed by the tree itself; listed so that a stale or rolled-back tree is caught.
# "date~commit": several commits can share a date, so on that very date the commit
# must match too (uhttpd had three others on the day of the /ubus RCE fix).
TREE_MINIMUMS = {
    "package/network/services/uhttpd": ("PKG_SOURCE_DATE", "2026-11-05~93b05e0b"),
    "package/network/services/odhcpd": ("PKG_SOURCE_DATE", "2026-12-06~2ff11d6"),
    "package/network/services/dropbear": ("PKG_VERSION", "2026.95"),
    "package/system/rpcd": ("PKG_SOURCE_DATE", "2026-10-28~469d7852"),
    "package/libs/libubox": ("PKG_SOURCE_DATE", "2026-11-27"),
    "package/libs/openssl": ("PKG_VERSION", "3.5.10"),
}

# Installed package -> minimum version, "~commit" as above. Prefix match ("*") covers ABI-suffixed names.
IMAGE_MINIMUMS = {
    "uhttpd": "2026.11.05~93b05e0b",
    "uhttpd-mod-ubus": "2026.11.05~93b05e0b",
    "procd": "2026.12.14~e9c33ebe",
    "libiwinfo2*": "2026.12.16~fddb8642",
    "libubox2*": "2026.11.27",
    "ca-bundle": "20261130",
    "odhcpd-ipv6only": "2026.12.06~2ff11d6",
    "dropbear": "2026.95",
    "rpcd": "2026.10.28~469d7852",
    "cgi-io": "2026.07.21~31cb3c89",
    "libopenssl3": "3.5.10",
    "dnsmasq-full": "2.93",
}


class FixError(Exception):
    pass


def parse(version):
    """"1.2.3", "2026-12-14~<commit>" or either with "-rN" -> (numeric key, commit).

    Anything else (rc/test releases, unexpanded make variables) is an error: guessing
    its order could pass an unfixed version.
    """
    m = re.fullmatch(r"(\d+(?:[.-]\d+)*?)(?:~([0-9a-f]{7,40}))?(?:-r\d+)?", version)
    if not m:
        raise FixError("cannot compare version %r; check by hand and update security-fixes.py" % version)
    return tuple(int(n) for n in re.split(r"[.-]", m.group(1))), m.group(2) or ""


def at_least(have, minimum):
    (have_key, have_commit), (min_key, min_commit) = parse(have), parse(minimum)
    n = min(len(have_commit), len(min_commit)) or None  # either may be abbreviated
    if have_key == min_key and min_commit and have_commit[:n] != min_commit[:n]:
        raise FixError("%s is from the same day as the fix %s but another commit; "
                       "check by hand and update security-fixes.py" % (have, minimum))
    return have_key >= min_key


def makefile(tree, pkg):
    path = tree / pkg / "Makefile"
    if not path.is_file():
        raise FixError("%s not found; the tree layout changed" % path)
    return path


def get_var(path, var):
    m = re.search(r"^%s[ \t]*:?=[ \t]*(.*?)[ \t]*$" % re.escape(var), path.read_text(encoding="utf-8"), re.M)
    if not m:
        raise FixError("%s has no %s" % (path, var))
    return m.group(1)


def tree_version(path, var):
    """The value of var, with the commit appended if var is the date of one."""
    have = get_var(path, var)
    return have + "~" + get_var(path, "PKG_SOURCE_VERSION") if var == "PKG_SOURCE_DATE" else have


def bump_target(fields):
    if "PKG_SOURCE_DATE" in fields:
        return "PKG_SOURCE_DATE", fields["PKG_SOURCE_DATE"] + "~" + fields["PKG_SOURCE_VERSION"]
    return "PKG_VERSION", fields["PKG_VERSION"]


def patch_files(tree, pkg):
    return sorted((tree / pkg / "patches").glob("*.patch"))


def has_subject(tree, pkg, subject, ignore=()):
    # Subjects wrap; compare with folded whitespace.
    for p in patch_files(tree, pkg):
        if p.name not in ignore and subject in " ".join(p.read_text(encoding="utf-8", errors="replace").split()):
            return True
    return False


def our_patches(name):
    files = sorted((PATCHES / name).glob("*.patch"))
    if not files:
        raise FixError("no patches in %s" % (PATCHES / name))
    return files


def same_patch(a, b):
    return a.is_file() and a.read_bytes() == b.read_bytes()


def dnsmasq_needed(tree):
    have = get_var(makefile(tree, DNSMASQ), "PKG_UPSTREAM_VERSION")
    if not at_least(have, DNSMASQ_VERSION):
        raise FixError("dnsmasq %s is older than %s; the backports do not apply" % (have, DNSMASQ_VERSION))
    return parse(have) == parse(DNSMASQ_VERSION)


def ustream_needed(tree):
    """Neither the source nor a patch of the tree's own has the fix."""
    if at_least(tree_version(makefile(tree, USTREAM), "PKG_SOURCE_DATE"), USTREAM_FIXED):
        return False
    return not has_subject(tree, USTREAM, USTREAM_SUBJECT, [p.name for p in our_patches("ustream-ssl")])


def hostapd_needed(tree):
    makefile(tree, HOSTAPD)
    return has_subject(tree, HOSTAPD, HOSTAPD_REVERT_SUBJECT)


def add_patch(tree, pkg, src):
    dst_dir = tree / pkg / "patches"
    dst_dir.mkdir(exist_ok=True)
    shutil.copyfile(src, dst_dir / src.name)
    print("    [%s] added %s" % (pkg.rsplit("/", 1)[-1], src.name))


def drop_patch(tree, pkg, src):
    """Remove our copy from a reused tree; a file the tree owns stays."""
    dst = tree / pkg / "patches" / src.name
    # An "-rd08-" name is never the tree's: drop an older revision of ours as well.
    if same_patch(dst, src) or ("-rd08-" in src.name and dst.is_file()):
        dst.unlink()
        print("    [%s] removed obsolete %s" % (pkg.rsplit("/", 1)[-1], src.name))


def apply(tree):
    for pkg, fields in BUMPS.items():
        path, (var, target) = makefile(tree, pkg), bump_target(fields)
        name, have = pkg.rsplit("/", 1)[-1], get_var(path, var)
        if at_least(tree_version(path, var), target):
            print("    [%s] %s already has the fix" % (name, have))
            continue
        text = path.read_text(encoding="utf-8")
        for key, value in fields.items():
            text, n = re.subn(r"^(%s[ \t]*:?=).*$" % key, lambda m, v=value: m.group(1) + v, text, flags=re.M)
            if n != 1:
                raise FixError("%s: expected one %s, found %d" % (path, key, n))
        path.write_text(text, encoding="utf-8")
        print("    [%s] %s -> %s" % (name, have, fields[var]))

    # Each patch is only valid while its condition holds: in a reused tree, drop it again
    # once upstream has caught up, or the package no longer builds.
    needed = dnsmasq_needed(tree)
    for src in our_patches("dnsmasq"):
        if not needed:
            drop_patch(tree, DNSMASQ, src)
        # OpenWrt uses these file names too; keep the tree's own copy.
        elif not (tree / DNSMASQ / "patches" / src.name).exists():
            add_patch(tree, DNSMASQ, src)

    for pkg, name, needed in ((USTREAM, "ustream-ssl", ustream_needed(tree)),
                              (HOSTAPD, "hostapd", hostapd_needed(tree))):
        for src in our_patches(name):
            if not needed:
                drop_patch(tree, pkg, src)
            elif not same_patch(tree / pkg / "patches" / src.name, src):
                add_patch(tree, pkg, src)


def check(tree):
    bad = []
    for pkg, (var, minimum) in list(TREE_MINIMUMS.items()) + [
            (p, bump_target(f)) for p, f in BUMPS.items()]:
        have = tree_version(makefile(tree, pkg), var)
        if not at_least(have, minimum):
            bad.append("%s: %s=%s, need >= %s" % (pkg, var, have, minimum))
    if dnsmasq_needed(tree):
        for src in our_patches("dnsmasq"):
            if not (tree / DNSMASQ / "patches" / src.name).is_file():
                bad.append("%s: missing patch %s" % (DNSMASQ, src.name))
    for pkg, name, needed in ((USTREAM, "ustream-ssl", ustream_needed(tree)),
                              (HOSTAPD, "hostapd", hostapd_needed(tree))):
        for src in our_patches(name) if needed else ():
            if not same_patch(tree / pkg / "patches" / src.name, src):
                bad.append("%s: missing patch %s" % (pkg, src.name))
    return bad


def check_image(db):
    installed, name = {}, None
    for line in db.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("P:"):
            name = line[2:]
        elif line.startswith("V:") and name:
            installed[name] = line[2:]
    bad = []
    for want, minimum in IMAGE_MINIMUMS.items():
        hits = {n: v for n, v in installed.items()
                if n == want or (want.endswith("*") and n.startswith(want[:-1]) and n[len(want) - 1:].isdigit())}
        if not hits:
            bad.append("%s: not installed (renamed? update IMAGE_MINIMUMS)" % want)
        for n, v in hits.items():
            try:
                if at_least(v, minimum):
                    print("    %s %s (>= %s)" % (n, v, minimum))
                else:
                    bad.append("%s %s, need >= %s" % (n, v, minimum))
            except FixError as e:
                bad.append("%s: %s" % (n, e))
    return bad


def main(argv):
    if len(argv) != 3 or argv[1] not in ("apply", "check", "check-image"):
        print(__doc__, file=sys.stderr)
        return 2
    target = pathlib.Path(argv[2])
    try:
        if argv[1] == "apply":
            apply(target)
        bad = check_image(target) if argv[1] == "check-image" else check(target)
    except (FixError, OSError) as e:
        bad = [str(e)]
    for b in bad:
        print("ERROR: security fix missing: " + b, file=sys.stderr)
    if not bad:
        print("==> security fixes: OK (%s)" % argv[1])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
