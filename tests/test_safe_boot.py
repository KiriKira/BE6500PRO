#!/usr/bin/env python3
"""Host unit tests for scripts/kexec-safe-boot.sh state machine & recovery guarantees."""

import os
import pathlib
import subprocess
import sys
import tempfile


def run_safe_boot(script: str, subcmd: str, env_extra: dict, *args: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env.update(env_extra)
    return subprocess.run(
        ["sh", script, subcmd, *args],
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
        q = text[text.index("quiesce_stock_services() {"):]
        q = q[:q.index("\n}\n")]
        # Hardware-verified quiesce on RD08 stock 5.4.213:
        # 1) Stop userspace services (mi-singbox/docker/miwifi-roam/cab_meshd)
        # 2) Stock `wifi down` stops VAPs, Q6 remoteprocs, and QCN9224 PCIe (cnss_pci_remove)
        # 3) Must NOT touch MLD bonding netdevs (qca_ol NETDEV_DOWN / bond_destroy_mlo Oops)
        #    and must NOT rmmod wifi_3_0 / qdf / qca_nss_dp
        # 4) ifdown wan + bring eth0/eth1 down (GMAC close + EDMA IRQ/NAPI disable)
        assert "DEADMAN_SEC=\"${DEADMAN_SEC:-120}\"" in text, "DEADMAN_SEC default should be 120s for rproc_shutdown budget"
        assert 'iw dev "$mld" del' not in q, "must NOT call iw dev del on MLD (triggers bond_destroy_mlo Oops)"
        assert 'ip link set dev "$mld" down' not in q, "must NOT bring MLD down (triggers qca_ol NETDEV_DOWN Oops)"
        assert "for iface in hostap_mld0 bhap_mld0 bhsta_mld0" not in q, \
            "must NOT bring *_mld0 interfaces down (triggers qca_ol strncmp('mld',3) Oops)"
        assert "rmmod_list" not in q, "must NOT rmmod wifi_3_0/qdf/qca_nss_dp (hang/Oops on stock 5.4)"
        assert "/etc/init.d/miwifi-roam stop" in q, "miwifi-roam must be stopped before wifi teardown"
        assert q.index("wifi down >>") < q.index("killall hostapd wpa_supplicant cnssdaemon"), \
            "cnssdaemon must stay alive until after wifi down finishes stopping remoteprocs"
        assert q.index("wifi down >>") < q.index("log_remoteproc_states"), \
            "remoteproc states must be logged after wifi down"
        assert "for iface in pppoe-wan eth0.1 eth0.2 eth1.3 eth1.4 br-lan br-miot eth0 eth1" in q, \
            "must bring WAN/LAN/EDMA interfaces down (GMAC close + EDMA IRQ/NAPI disable)"
        assert "eth0_f & 1" in q and "eth1_f & 1" in q, "must verify eth0/eth1 IFF_UP==0 before kexec"
        assert q.index("log_remoteproc_states") < q.rindex("ifdown wan"), \
            "Wi-Fi/Q6 teardown should complete before WAN/LAN teardown"
        assert "echo w > /proc/sysrq-trigger" in text, "dead-man must dump D-state tasks before sysrq b"
        assert "sync & sleep 5; echo b > /proc/sysrq-trigger 2>/dev/null; sleep 2; reboot -f -n" in text, \
            "dead-man must bound sync (background + 5 s), then sysrq b, then reboot -f -n"
        assert "sync; reboot -f;" not in text, "dead-man must not block on a foreground sync"
        assert 'deadman_report "quiesce done"' in text, "dead-man budget report missing"
        assert "[rd08-kexec +$(uptime_s)s]" in text, "log lines must carry uptime stamps"

        # 7. WDT bite canary: refuse while auto-boot is enabled; record a no-bite FAIL;
        #    PASS only after a real reset (different boot_id) with the stamped trace page.
        stub_bin = tmp_path / "stubbin"
        stub_bin.mkdir()
        (stub_bin / "lsmod").write_text("#!/bin/sh\necho 'rd08_kexec 16384 0'\n", encoding="utf-8")
        (stub_bin / "lsmod").chmod(0o755)
        (boot_dir / "rd08_kexec.ko").write_bytes(b"\x7fELF")
        loader = boot_dir / "rd08-kexec-load"
        loader.write_text("#!/bin/sh\necho \"loader $*\"\nexit 4\n", encoding="utf-8")
        loader.chmod(0o755)
        canary_env = dict(base_env, KEXEC_DEV="/dev/null",
                          PATH=str(stub_bin) + os.pathsep + os.environ.get("PATH", ""))
        flag = state_dir / "wdt_canary"
        done = state_dir / "wdt_canary.done"

        run_safe_boot(script, "enable-auto", canary_env)
        res = run_safe_boot(script, "wdt-canary", canary_env, "10")
        assert res.returncode == 1 and "auto-boot is enabled" in res.stderr, res.stderr
        assert not flag.exists()
        run_safe_boot(script, "disable-auto", canary_env)

        res = run_safe_boot(script, "wdt-canary", canary_env, "abc")
        assert res.returncode == 2, res.stderr

        res = run_safe_boot(script, "wdt-canary", canary_env, "10")
        assert res.returncode == 1, res.stdout + res.stderr
        assert "loader --wdt-canary 10 --canary-file" in res.stdout, res.stdout
        assert "returned-no-bite rc=4" in flag.read_text(encoding="utf-8")
        res = run_safe_boot(script, "wdt-canary-result", canary_env)
        assert res.returncode == 1 and "RESULT: FAIL" in res.stdout, res.stdout
        assert not flag.exists() and done.exists()

        # Pre-arm failure (rc=5) must be distinguished from no-bite FAIL.
        loader.write_text("#!/bin/sh\necho \"loader $*\"\nexit 5\n", encoding="utf-8")
        res = run_safe_boot(script, "wdt-canary", canary_env, "10")
        assert res.returncode == 1 and "returned-pre-arm rc=5" in flag.read_text(encoding="utf-8")
        res = run_safe_boot(script, "wdt-canary-result", canary_env)
        assert res.returncode == 1 and "RESULT: ERROR (not armed)" in res.stdout, res.stdout
        assert not flag.exists() and "result ERROR-not-armed" in done.read_text(encoding="utf-8")

        boot_id = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        flag.write_text("armed 1700000000 boot_id=%s bite=10s\n" % boot_id, encoding="utf-8")
        res = run_safe_boot(script, "wdt-canary-result", canary_env)
        assert res.returncode == 1 and "RESULT: PENDING" in res.stdout, res.stdout
        assert flag.exists()

        # 7b. Owned page kept matching WDT_CANARY stamp -> still INCONCLUSIVE (rc=2, NEVER PASS / rc=0)
        #     because stock 5.4 exposes no hardware reset-reason register; never probes unowned 0x57f00000.
        meta = state_dir / "wdt_canary.meta"
        dumper = boot_dir / "ramoops-dump"

        def page_dumper(stamps):
            body = "#!/bin/sh\necho \"dumper $*\"\ncase \"$*\" in\n"
            for addr, ts in stamps.items():
                body += ("*\"--addr %s \"*) echo '  stage        : 15 WDT_CANARY (bite test)'; "
                         "echo '  canary_ts    : %s' ;;\n" % (addr, ts))
            body += "*) echo 'no RD8T magic'; exit 3 ;;\nesac\n"
            dumper.write_text(body, encoding="utf-8")
            dumper.chmod(0o755)

        def arm_again():
            flag.write_text("armed 1700000000 boot_id=00000000-0000-0000-0000-000000000000 bite=10s\n",
                            encoding="utf-8")
            meta.write_text("trace_pa=0x56412000 stamp=1700000001\n", encoding="utf-8")

        page_dumper({"0x56412000": "1700000001"})
        arm_again()
        res = run_safe_boot(script, "wdt-canary-result", canary_env)
        assert res.returncode == 2 and "RESULT: INCONCLUSIVE" in res.stdout, res.stdout + res.stderr
        assert "RESULT: PASS" not in res.stdout, res.stdout
        assert "--addr 0x56412000" in res.stdout, res.stdout
        assert "0x57f00000" not in res.stdout, res.stdout
        assert "CHECK: rebooted=yes" in res.stdout, res.stdout
        assert "CHECK: trace_preserved=yes" in res.stdout, res.stdout
        assert "CHECK: wdt_bite_confirmed=inconclusive" in res.stdout, res.stdout
        assert not flag.exists() and "result INCONCLUSIVE-warm-reset" in done.read_text(encoding="utf-8")

        # A stale WDT_CANARY record from an older canary run must not count as trace_preserved=yes.
        page_dumper({"0x56412000": "1600000000"})
        arm_again()
        res = run_safe_boot(script, "wdt-canary-result", canary_env)
        assert res.returncode == 4 and "RESULT: INCONCLUSIVE" in res.stdout, res.stdout + res.stderr
        assert "CHECK: trace_preserved=no" in res.stdout, res.stdout
        assert "result INCONCLUSIVE-no-trace" in done.read_text(encoding="utf-8")

        res = run_safe_boot(script, "status", canary_env)
        assert "WDT_CANARY=DONE" in res.stdout, res.stdout

        # Rebooted but owned canary page did not survive -> INCONCLUSIVE (rc=4), NEVER PASS.
        dumper.write_text("#!/bin/sh\necho 'no RD8T magic'\nexit 3\n", encoding="utf-8")
        arm_again()
        res = run_safe_boot(script, "wdt-canary-result", canary_env)
        assert res.returncode == 4 and "RESULT: INCONCLUSIVE" in res.stdout, res.stdout + res.stderr
        assert "CHECK: trace_preserved=no" in res.stdout, res.stdout
        assert "result INCONCLUSIVE-no-trace" in done.read_text(encoding="utf-8")

        # 8. dump-log reads ONLY the owned page recorded in last_trace_pa and compares
        #    the unique per-EXEC attempt_id (never reuses trace_pa as session ID, never probes 0x57f00000).
        dumper.write_text(
            "#!/bin/sh\necho \"dumper $*\"\ncase \"$*\" in\n"
            "*\"--addr 0x5a001000 \"*) echo '  stage        : 7 -> TRAMP_MMU_OFF'; "
            "echo '  attempt_id   : 0x1122334455667788 (unique per-EXEC session ID; compare last_trace_pa)' ;;\n"
            "esac\n", encoding="utf-8")
        (state_dir / "last_trace_pa").write_text(
            "trace_pa=0x5a001000 attempt_id=0x1122334455667788\n", encoding="utf-8")
        res = run_safe_boot(script, "dump-log", canary_env)
        assert "0x57f00000" not in res.stdout, res.stdout
        assert "--addr 0x5a001000 --dump-trace" in res.stdout, res.stdout
        assert "attempt_id: MATCH (0x1122334455667788)" in res.stdout, res.stdout

        # Same trace_pa reused on a new EXEC attempt with a different attempt_id -> STALE.
        (state_dir / "last_trace_pa").write_text(
            "trace_pa=0x5a001000 attempt_id=0x9988776655443322\n", encoding="utf-8")
        res = run_safe_boot(script, "dump-log", canary_env)
        assert "attempt_id: STALE" in res.stdout, res.stdout

        # 8b. Trusted fallback: when last_trace_pa is missing, dump-log recovers BOTH
        #     trace_pa and attempt_id together from the current attempt's last_boot.log.
        (state_dir / "last_trace_pa").unlink()
        (state_dir / "last_boot.log").write_text(
            "=== Stage-1 kexec attempt ===\n"
            "  trace  : module-owned PA 0x5a001000 attempt_id=0x1122334455667788 (4 KiB, added to /memreserve/)\n",
            encoding="utf-8")
        res = run_safe_boot(script, "dump-log", canary_env)
        assert "source=last_boot.log" in res.stdout, res.stdout
        assert "--addr 0x5a001000 --dump-trace" in res.stdout, res.stdout
        assert "attempt_id: MATCH (0x1122334455667788)" in res.stdout, res.stdout
        # Must NOT recover a bare PA without attempt_id.
        (state_dir / "last_boot.log").write_text("  trace  : module-owned PA 0x5a001000\n", encoding="utf-8")
        res = run_safe_boot(script, "dump-log", canary_env)
        assert "(no last_trace_pa recorded)" in res.stdout, res.stdout

        # 9. Preinit overlay must NOT blindly fall back to ${ubi_dev}_0 when named volume is absent,
        # and must pass a nodev UBI specifier (no /dev/ prefix) since preinit runs without devtmpfs.
        preinit = pathlib.Path(script).resolve().parent.parent / "openwrt/files/lib/preinit/75_rd08_isolated_overlay"
        preinit_txt = preinit.read_text(encoding="utf-8")
        assert 'ubi_vol="/dev/${ubi_dev}_0"' not in preinit_txt, "preinit must not fall back blindly to _0"
        assert 'ubi_vol="${ubi_dev}_0"' not in preinit_txt, "preinit must not fall back blindly to _0"
        assert 'ubi_vol="/dev/${v##*/}"' not in preinit_txt, "preinit must not use /dev/ node path before devtmpfs/procd"
        assert 'ubi_vol="${v##*/}"' in preinit_txt, "preinit must mount using nodev UBI specifier (e.g. ubi9_0)"

        # 10. OpenWrt 6.18 BusyBox disables the `mountpoint` applet; none of our
        # openwrt/files scripts may invoke `mountpoint`.
        owrt_files = pathlib.Path(script).resolve().parent.parent / "openwrt/files"
        for p in owrt_files.rglob("*"):
            if p.is_file():
                txt = p.read_text(encoding="utf-8", errors="ignore")
                for line in txt.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("#"):
                        continue
                    assert "mountpoint " not in stripped, f"{p}: must not call unavailable BusyBox mountpoint applet"

    print("safe-boot state machine tests passed (10 cases)")


if __name__ == "__main__":
    main()
