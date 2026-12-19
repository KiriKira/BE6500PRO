#!/usr/bin/env python3
"""Offline unit tests for host/rd08-bringup.py CLI, validation, and unpacking."""

import importlib.util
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
                return 0, "RESULT: PASS", ""
            return 0, "", ""

        saved = (mod.run_remote, mod.time)
        mod.run_remote, mod.time = fake_run_remote, FakeTime()
        try:
            return mod.cmd_wdt_canary(ns), cmds
        finally:
            mod.run_remote, mod.time = saved

    rc, cmds = run_canary(["AAA", None, None, "BBB"])
    assert rc == 0, cmds
    assert any("kexec-safe-boot.sh wdt-canary 7" in c for c in cmds), cmds
    assert any("wdt-canary-result" in c for c in cmds), cmds
    rc, cmds = run_canary(["AAA"] + ["AAA"] * 20)
    assert rc == 1, cmds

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
