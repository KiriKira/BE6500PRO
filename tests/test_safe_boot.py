#!/usr/bin/env python3
"""Host unit tests for scripts/kexec-safe-boot.sh state machine & recovery guarantees."""

import os
import pathlib
import subprocess
import sys
import tempfile


def run_safe_boot(script: str, subcmd: str, env_extra: dict) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env.update(env_extra)
    return subprocess.run(
        ["sh", script, subcmd],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def main() -> None:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <path/to/kexec-safe-boot.sh>", file=sys.stderr)
        sys.exit(2)

    script = sys.argv[1]
    assert pathlib.Path(script).is_file(), f"Missing script: {script}"

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        boot_dir = tmp_path / "boot"
        state_dir = tmp_path / "state"
        gpio_file = tmp_path / "gpio"
        boot_dir.mkdir()
        state_dir.mkdir()

        base_env = {
            "BOOT_DIR": str(boot_dir),
            "STATE_DIR": str(state_dir),
            "GRACE_SEC": "2",
            "GPIO_DEBUG_FILE": str(gpio_file),
        }

        # 1. Default state: auto-boot is skipped when auto_boot_enabled is absent
        res = run_safe_boot(script, "auto-boot", base_env)
        assert res.returncode == 0, f"expected rc=0, got {res.returncode}: {res.stderr}"
        assert "Auto-boot skipped" in res.stdout, res.stdout
        assert not (state_dir / "kexec_trial").exists()

        # 2. enable-auto / disable-auto / status transitions
        res = run_safe_boot(script, "enable-auto", base_env)
        assert res.returncode == 0, res.stderr
        assert (state_dir / "auto_boot_enabled").exists()
        assert not (state_dir / "auto_boot_disabled").exists()

        res = run_safe_boot(script, "status", base_env)
        assert res.returncode == 0, res.stderr
        assert "AUTO_ENABLED=PRESENT" in res.stdout, res.stdout
        assert "AUTO_DISABLED=ABSENT" in res.stdout, res.stdout

        res = run_safe_boot(script, "disable-auto", base_env)
        assert res.returncode == 0, res.stderr
        assert not (state_dir / "auto_boot_enabled").exists()
        assert (state_dir / "auto_boot_disabled").exists()

        # 3. Pre-existing kexec_trial triggers rollback & permanent auto_boot_disabled latch
        run_safe_boot(script, "enable-auto", base_env)
        (state_dir / "kexec_trial").write_text("trial 12345\n", encoding="utf-8")
        res = run_safe_boot(script, "auto-boot", base_env)
        assert res.returncode == 0, res.stderr
        assert "ROLLBACK DETECTED" in res.stdout, res.stdout
        assert not (state_dir / "kexec_trial").exists(), "kexec_trial should be cleared"
        assert (state_dir / "auto_boot_disabled").exists(), "auto_boot_disabled must be set on rollback"

        # 4. Physical Mesh button (gpio16 in low) aborts during grace window and locks auto_boot_disabled
        run_safe_boot(script, "enable-auto", base_env)
        gpio_file.write_text(
            "gpiochip0: GPIOs 459-511, parent: platform/1000000.pinctrl, 1000000.pinctrl:\n"
            " gpio16  : in  low  func0 8mA pull up\n"
            " gpio43  : in  high func0 8mA pull up\n",
            encoding="utf-8",
        )
        res = run_safe_boot(script, "auto-boot", base_env)
        assert res.returncode == 0, res.stderr
        assert "ABORTED during grace window" in res.stdout, res.stdout
        assert not (state_dir / "kexec_trial").exists()
        assert (state_dir / "auto_boot_disabled").exists()

        # 5. Preflight failure (missing loader/ko) disables auto-boot & removes trial flag without quiesce
        run_safe_boot(script, "enable-auto", base_env)
        gpio_file.write_text(
            " gpio16  : in  high func0 8mA pull up\n",
            encoding="utf-8",
        )
        env_nograce = dict(base_env, GRACE_SEC="0")
        res = run_safe_boot(script, "auto-boot", env_nograce)
        assert res.returncode == 1, f"expected rc=1 on missing loader, got {res.returncode}"
        assert "Preflight failed before quiesce" in res.stdout, res.stdout
        assert not (state_dir / "kexec_trial").exists()
        assert (state_dir / "auto_boot_disabled").exists()

        # 6. Hardening invariants must stay present in the script (static checks)
        text = pathlib.Path(script).read_text(encoding="utf-8")
        assert "start_deadman" in text, "userspace dead-man helper missing"
        assert "trap on_exit_check EXIT HUP INT TERM PIPE" in text, "signal traps not widened past EXIT"
        assert "--check-reserved" in text, "stage-2 reserved-memory preflight missing"
        assert "watchdog.open_timeout=" in text, "watchdog.open_timeout cmdline guard missing"
        assert "pstore.compress=none" in text, "pstore.compress=none cmdline guard missing"
        assert "panic=5" in text, "panic= cmdline guard missing"
        assert "/sys/class/remoteproc" in text, "clean Q6/WCSS remoteproc stop missing"
        assert "ifdown wan" in text, "PPPoE WAN teardown missing"

    print("safe-boot state machine tests passed (6 cases)")


if __name__ == "__main__":
    main()
