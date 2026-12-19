#!/usr/bin/env python3
"""Offline unit tests for host/rd08-bringup.py CLI, validation, and unpacking."""

import importlib.util
import os
import pathlib
import py_compile
import subprocess
import sys
import tarfile
import tempfile


def load_module(script_path: pathlib.Path):
    spec = importlib.util.spec_from_file_location("rd08_bringup", str(script_path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sshstr(b):
    import struct as _s
    return _s.pack(">I", len(b)) + b


def check_host_key_logic(mod):
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
    except ImportError:
        print("SKIP host-key signature tests (no cryptography)")
        return
    h = b"exchange-hash-" + bytes(range(18))

    ed = ed25519.Ed25519PrivateKey.generate()
    ed_pub = ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ks_ed = _sshstr(b"ssh-ed25519") + _sshstr(ed_pub)
    sig_ed = _sshstr(b"ssh-ed25519") + _sshstr(ed.sign(h))
    assert mod.verify_host_signature(ks_ed, sig_ed, h, "ssh-ed25519") == "ssh-ed25519"
    bad = _sshstr(b"ssh-ed25519") + _sshstr(ed.sign(h + b"x"))
    for blob, alg in ((bad, "ssh-ed25519"), (sig_ed, "rsa-sha2-256")):
        try:
            mod.verify_host_signature(ks_ed, blob, h, alg)
            raise AssertionError("bad ed25519 signature / alg accepted")
        except mod.HostKeyError:
            pass

    rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = rk.public_key().public_numbers()

    def mpint(v):
        b = v.to_bytes((v.bit_length() + 8) // 8, "big")
        return _sshstr(b)

    ks_rsa = _sshstr(b"ssh-rsa") + mpint(nums.e) + mpint(nums.n)
    for alg, dig in (("rsa-sha2-256", hashes.SHA256()), ("ssh-rsa", hashes.SHA1())):
        sig = _sshstr(alg.encode()) + _sshstr(rk.sign(h, padding.PKCS1v15(), dig))
        assert mod.verify_host_signature(ks_rsa, sig, h, alg) == "ssh-rsa"
    forged = _sshstr(b"rsa-sha2-256") + _sshstr(rk.sign(b"other", padding.PKCS1v15(), hashes.SHA256()))
    try:
        mod.verify_host_signature(ks_rsa, forged, h, "rsa-sha2-256")
        raise AssertionError("forged RSA signature accepted")
    except mod.HostKeyError:
        pass

    fp = mod.ssh_fingerprint(ks_ed)
    assert fp.startswith("SHA256:") and not fp.endswith("=")
    with tempfile.TemporaryDirectory() as tmp:
        kh = pathlib.Path(tmp) / "sub" / "known_hosts"
        store = mod.HostKeyStore(kh)
        store.check("10.0.0.1", 22, fp, "ssh-ed25519")          # TOFU
        assert fp in kh.read_text()
        store.check("10.0.0.1", 22, fp, "ssh-ed25519")          # known
        other = mod.ssh_fingerprint(ks_rsa)
        try:
            store.check("10.0.0.1", 22, other, "ssh-rsa")       # changed -> refused
            raise AssertionError("unknown key for a known address accepted")
        except mod.HostKeyError as e:
            assert e.fingerprint == other
        mod.HostKeyStore(kh, accept_new=True).check("10.0.0.1", 22, other, "ssh-rsa")
        mod.HostKeyStore(kh).check("10.0.0.1", 22, other, "ssh-rsa")  # both keys now known
        mod.HostKeyStore(kh, pins=[fp]).check("10.0.0.9", 22, fp, "ssh-ed25519")
        try:
            mod.HostKeyStore(kh, pins=[fp]).check("10.0.0.1", 22, other, "ssh-rsa")
            raise AssertionError("pin bypassed")
        except mod.HostKeyError:
            pass
        ns = mod.build_parser().parse_args(["--known-hosts", str(kh), "preflight"])
        opts = mod.system_ssh_hostkey_opts(ns)
        assert "StrictHostKeyChecking=accept-new" in opts and "StrictHostKeyChecking=no" not in opts, opts
        # GPT #5: --use-system-ssh must refuse unsupported --host-key and --accept-new-host-key
        for bad_args in (
            ["--use-system-ssh", "--known-hosts", str(kh), "--host-key", fp, "preflight"],
            ["--use-system-ssh", "--known-hosts", str(kh), "--accept-new-host-key", "preflight"],
        ):
            try:
                mod.system_ssh_hostkey_opts(mod.build_parser().parse_args(bad_args))
                raise AssertionError(f"Expected SystemExit for {bad_args}")
            except SystemExit:
                pass


class _FakeTime:
    def __init__(self):
        self.t = 0.0

    def sleep(self, s):
        self.t += s

    def monotonic(self):
        return self.t

    def strftime(self, fmt):
        return "test"


def check_boot_once_logic(mod, parser):
    ns = parser.parse_args(["--password", "x", "boot-once", "--timeout", "120"])

    def run(script, verify_seq=None, dump_seq=None, fail_grep_once=False):
        """script: list of boot_id answers (str / None / exception) after the initial one."""
        seq = iter(script)
        v_iter = iter(verify_seq) if verify_seq is not None else None
        d_iter = iter(dump_seq) if dump_seq is not None else None
        state = {"bid": None, "calls": [], "verify": 0, "dump": 0, "grep_failed": False}

        def fake_run_remote(args, cmd, stdin_bytes=None, timeout=120.0):
            state["calls"].append(cmd)
            if "boot_id" in cmd:
                v = next(seq)
                if isinstance(v, Exception):
                    raise v
                if v is None:
                    raise OSError("down")
                state["bid"] = v[0]
                state["exit"] = v[1] if len(v) > 1 else ""
                return 0, v[0] + "\n", ""
            if "RD08_BOOT_ONCE_EXIT" in cmd and "grep" in cmd:
                if fail_grep_once and not state["grep_failed"]:
                    state["grep_failed"] = True
                    raise ConnectionResetError("quiesce dropped br-lan")
                return 0, state.get("exit", ""), ""
            if cmd == "uname -r":
                if state["bid"] == "NEW618":
                    return 0, "6.18.1\n", ""
                if state["bid"] == "NEW612":
                    return 0, "6.12.0\n", ""
                return 0, "5.4.213\n", ""
            return 0, "", ""

        def fake_verify(a):
            state["verify"] += 1
            if v_iter is None:
                return 0
            outcome = next(v_iter)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        def fake_dump(a):
            state["dump"] += 1
            if d_iter is None:
                return 0
            outcome = next(d_iter)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        saved = (mod.run_remote, mod.time, mod.cmd_verify_618, mod.cmd_dump_log)
        mod.run_remote, mod.time = fake_run_remote, _FakeTime()
        mod.cmd_verify_618 = fake_verify
        mod.cmd_dump_log = fake_dump
        try:
            return mod.cmd_boot_once(ns), state
        finally:
            mod.run_remote, mod.time, mod.cmd_verify_618, mod.cmd_dump_log = saved

    # stock still answering with the SAME boot_id (quiescing) must not read as rollback;
    # transient connection drop during grep must NOT crash boot-once (New-2).
    rc, st = run([("OLD",), ("OLD",), None, ("NEW618",)], fail_grep_once=True)
    assert rc == 0 and st["verify"] == 1 and st["dump"] == 0, st["calls"]
    assert any('RD08_BOOT_ONCE_EXIT=$?' in c for c in st["calls"]), st["calls"]
    # GPT #6 / PR3 #3: verify-618 failure must propagate non-zero without retry; non-6.18 6.x must not pass.
    rc, st = run([("OLD",), None, ("NEW618",)], verify_seq=[1])
    assert rc == 1 and st["verify"] == 1, st["calls"]
    # PR3 #3 + PR3-r2 P2 #1: transient SSH error or rc=255 in cmd_verify_618 retries within deadline;
    # HostKeyError returns 3; real non-255 acceptance failure propagates immediately without retry.
    rc, st = run([("OLD",), ("NEW618",), ("NEW618",)], verify_seq=[ConnectionResetError("drop"), 0])
    assert rc == 0 and st["verify"] == 2, st
    rc, st = run([("OLD",), ("NEW618",), ("NEW618",)], verify_seq=[255, 0])
    assert rc == 0 and st["verify"] == 2, st
    rc, st = run([("OLD",), ("NEW618",)], verify_seq=[mod.HostKeyError("changed", "SHA256:z")])
    assert rc == 3 and st["verify"] == 1, st
    rc, st = run([("OLD",), None, ("NEW612",)])
    assert rc == 1 and st["verify"] == 0, st["calls"]
    rc, st = run([("OLD",), None, ("RB54",)])
    assert rc == 1 and st["dump"] == 1, st["calls"]
    # PR3 #3 + PR3-r2 P2 #1: transient SSH error or rc=255 in cmd_dump_log retries within deadline; HostKeyError returns 3.
    rc, st = run([("OLD",), ("RB54",), ("RB54",)], dump_seq=[ConnectionResetError("drop"), 0])
    assert rc == 1 and st["dump"] == 2, st
    rc, st = run([("OLD",), ("RB54",), ("RB54",)], dump_seq=[255, 0])
    assert rc == 1 and st["dump"] == 2, st
    rc, st = run([("OLD",), ("RB54",)], dump_seq=[mod.HostKeyError("changed", "SHA256:y")])
    assert rc == 3 and st["dump"] == 1, st
    rc, st = run([("OLD",), ("OLD", "RD08_BOOT_ONCE_EXIT=1\nERROR: preflight")])
    assert rc == 1 and st["dump"] == 0 and st["verify"] == 0, st["calls"]
    rc, st = run([("OLD",), mod.HostKeyError("new key", "SHA256:x")])
    assert rc == 3, st["calls"]

    # PR3-r2 P2 #1: system-SSH rc=255 classifies HostKeyError vs SSHTransportError cleanly,
    # and cmd_dump_log refuses to write a bogus save file on non-zero/transport failure.
    with tempfile.TemporaryDirectory() as tmp:
        kh = pathlib.Path(tmp) / "kh"
        sys_ns = parser.parse_args(["--use-system-ssh", "--known-hosts", str(kh), "preflight"])
        saved_sub = mod.subprocess.run
        try:
            mod.subprocess.run = lambda *a, **kw: subprocess.CompletedProcess(
                a[0], 255, b"", b"ssh: connect to host 192.168.31.1 port 22: Connection reset by peer\n")
            try:
                mod.run_remote(sys_ns, "uname -r")
                raise AssertionError("expected SSHTransportError on system ssh rc=255")
            except mod.SSHTransportError:
                pass

            mod.subprocess.run = lambda *a, **kw: subprocess.CompletedProcess(
                a[0], 255, b"", b"@@@@@@@@@@@@@@@@@@@@@@@@\n@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @\nHost key verification failed.\n")
            try:
                mod.run_remote(sys_ns, "uname -r")
                raise AssertionError("expected HostKeyError on system ssh host key failure")
            except mod.HostKeyError:
                pass
        finally:
            mod.subprocess.run = saved_sub

        # cmd_dump_log must NOT save an incomplete file on rc != 0 and must raise on rc == 255.
        save_p = pathlib.Path(tmp) / "postmortem.log"
        dump_ns = parser.parse_args(["--password", "x", "dump-log", "--save", str(save_p)])
        saved_rr = mod.run_remote
        try:
            mod.run_remote = lambda *a, **kw: (255, "", "connection reset")
            try:
                mod.cmd_dump_log(dump_ns)
                raise AssertionError("expected SSHTransportError on dump-log rc=255")
            except mod.SSHTransportError:
                pass
            assert not save_p.exists(), "must not save postmortem on rc=255"

            mod.run_remote = lambda *a, **kw: (1, "partial", "err")
            assert mod.cmd_dump_log(dump_ns) == 1
            assert not save_p.exists(), "must not save incomplete postmortem on rc=1"

            mod.run_remote = lambda *a, **kw: (0, "full log\n", "")
            assert mod.cmd_dump_log(dump_ns) == 0
            assert save_p.is_file() and "full log" in save_p.read_text(encoding="utf-8")
        finally:
            mod.run_remote = saved_rr


def check_fetch_logic(mod, parser):
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        src = tmp_path / "src" / "openwrt-boot"
        src.mkdir(parents=True)
        for name in mod.REQUIRED_BUNDLE_FILES:
            (src / name).write_bytes(b"x")
        tgz = tmp_path / "bundle.tar.gz"
        with tarfile.open(tgz, "w:gz") as tf:
            tf.add(src, arcname="openwrt-boot")
        log = tmp_path / "gh.log"
        gh = tmp_path / "gh"
        gh.write_text(
            "#!/bin/sh\n"
            f"echo \"$*\" >> '{log}'\n"
            "case \"$1 $2\" in\n"
            "  'run list') echo '4242 main 0123456789abcdef' ;;\n"
            "  'run download') while [ $# -gt 0 ]; do [ \"$1\" = -D ] && d=\"$2\"; shift; done;"
            f" cp '{tgz}' \"$d/rd08-openwrt-6.18-bundle.tar.gz\" ;;\n"
            "esac\n")
        gh.chmod(0o755)
        out = tmp_path / "out"
        (out / "openwrt-boot").mkdir(parents=True)
        (out / "openwrt-boot" / "stale").write_text("old")
        (out / "keep-me.txt").write_text("user file")
        (out / "user-dir").mkdir()
        saved = mod.find_gh_cmd
        mod.find_gh_cmd = lambda: (str(gh), dict(os.environ))
        try:
            ns = parser.parse_args(["fetch", "--out", str(out)])
            assert mod.cmd_fetch(ns) == 0
        finally:
            mod.find_gh_cmd = saved
        assert (out / "keep-me.txt").is_file() and (out / "user-dir").is_dir(), "fetch wiped unrelated files"
        assert not (out / "openwrt-boot" / "stale").exists(), "stale bundle not replaced"
        calls = log.read_text()
        assert "--workflow build-rd08-6.18.yml" in calls and "--branch main" in calls, calls
        assert "run download 4242" in calls, calls


def main() -> None:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <path/to/rd08-bringup.py>", file=sys.stderr)
        sys.exit(2)

    script = pathlib.Path(sys.argv[1]).resolve()
    assert script.is_file(), f"Missing {script}"

    # 1. Bytecode syntax check (compile into temp file so host/__pycache__ stays clean)
    with tempfile.NamedTemporaryFile(suffix=".pyc") as pf:
        py_compile.compile(str(script), cfile=pf.name, doraise=True)

    # 2. --help CLI exit 0
    res = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    for sub in ["fetch", "stage", "preflight", "boot-once", "verify-618", "dump-log", "reboot-stock", "wdt-canary"]:
        assert sub in res.stdout, f"Missing subcommand {sub} in help"

    mod = load_module(script)

    # 3. Parser option checks
    parser = mod.build_parser()
    ns = parser.parse_args(["--host", "10.0.0.1", "boot-once", "--skip-dev-shutdown", "--no-rmmod", "--timeout", "180"])
    assert ns.host == "10.0.0.1"
    assert ns.skip_dev_shutdown is True
    assert ns.skip_syscore is False
    assert ns.no_rmmod is True
    assert ns.timeout == 180

    # 3b. wdt-canary: PASS only on a NEW boot_id; same boot past the deadline = no bite.
    ns = parser.parse_args(["--password", "x", "wdt-canary", "--bite", "7"])
    assert ns.bite == 7 and ns.timeout == 240

    class FakeTime:
        def __init__(self):
            self.t = 0.0

        def sleep(self, s):
            self.t += s

        def monotonic(self):
            return self.t

    def run_canary(boot_ids):
        seq = iter(boot_ids)
        cmds = []

        def fake_run_remote(args, cmd, stdin_bytes=None, timeout=120.0):
            cmds.append(cmd)
            if "boot_id" in cmd:
                v = next(seq)
                if v is None:
                    raise OSError("router down")
                return 0, v + "\n", ""
            if "wdt-canary-result" in cmd:
                return 2, "RESULT: INCONCLUSIVE (warm reset after WDT arm observed)", ""
            return 0, "", ""

        saved = (mod.run_remote, mod.time)
        mod.run_remote, mod.time = fake_run_remote, FakeTime()
        try:
            return mod.cmd_wdt_canary(ns), cmds
        finally:
            mod.run_remote, mod.time = saved

    rc, cmds = run_canary(["AAA", None, None, "BBB"])
    assert rc == 2, cmds
    assert any("kexec-safe-boot.sh wdt-canary 7" in c for c in cmds), cmds
    assert any("wdt-canary-result" in c for c in cmds), cmds
    rc, cmds = run_canary(["AAA"] + ["AAA"] * 20)
    assert rc == 1, cmds

    # 3c. SSH host authentication: signature over H must verify; store pins keys.
    check_host_key_logic(mod)

    # 3d. boot-once judges by boot_id, not `uname -r`.
    check_boot_once_logic(mod, parser)

    # 3e. fetch: filtered run selection, never wipes unrelated files in --out.
    check_fetch_logic(mod, parser)

    # 4. Bundle validation (incomplete vs complete + tarball unpacking)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        bad_dir = tmp_path / "bad"
        bad_dir.mkdir()
        (bad_dir / "Image.gz").write_bytes(b"gz")
        try:
            mod.validate_bundle_dir(bad_dir)
            raise AssertionError("Expected ValueError on incomplete bundle")
        except ValueError as e:
            assert "missing required files" in str(e)

        good_dir = tmp_path / "openwrt-boot"
        good_dir.mkdir()
        for name in mod.REQUIRED_BUNDLE_FILES:
            (good_dir / name).write_bytes(f"dummy-{name}".encode())

        manifest = mod.validate_bundle_dir(good_dir)
        assert set(manifest.keys()) == set(mod.REQUIRED_BUNDLE_FILES)

        # Also test resolving a .tar.gz archive
        tgz = tmp_path / "bundle.tar.gz"
        with tarfile.open(tgz, "w:gz") as tf:
            tf.add(good_dir, arcname="openwrt-boot")
        resolved = mod.resolve_bundle_source(tgz, tmp_path / "work")
        assert resolved.name == "openwrt-boot"
        manifest2 = mod.validate_bundle_dir(resolved)
        assert manifest2["Image.gz"][1] == manifest["Image.gz"][1]

    print("test_bringup_cli: ALL PASSED")


if __name__ == "__main__":
    main()
