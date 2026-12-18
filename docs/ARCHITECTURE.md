# RD08 (`BE6500 Pro`) 隔离环境与安全回退架构说明

## 1. 硬件与闪存空间隔离设计（无需 U 盘）

小米 BE6500 Pro (`RD08`) 机身无外置 USB 口，因此全部存储基于机身 512 MiB SPI-NAND 中的两个用户分区实现 **双系统完全物理与逻辑隔离**：

| 分区 / 挂载点 | 文件系统 | 当前可用空间 | 存放内容 | 隔离边界 |
| :--- | :--- | :--- | :--- | :--- |
| `0:SBL1`, `0:APPSBL`, `rootfs`, `rootfs_1`, `0:ART`, `nvram`, `bdata` | 原厂引导与系统 | — | 原厂 MiWiFi `1.1.26`（Linux `5.4.213` + `iptables 1.6.2` + `mi-singbox`） | **永不写入** |
| `/data/other` (`other_enc` LUKS) | `ext4` | `101.6 MiB` | `/data/other/openwrt-boot/`（约 25–35 MiB：`.ko`、加载器、`Image.gz`、`rd08.dtb`） | 仅 Stage-1 5.4 读取；不修改 `docker`/`central`/`mi-singbox` |
| `/data/other_vol` (`mtd28` `ubi28:data`) | **未加密 UBIFS** | `28.6 MiB` | `/data/other_vol/openwrt/{upper,work,state,data}`（硬上限 <=18 MiB，保留 >=10 MiB 余量） | 绝不触碰同目录下的原厂加密容器 `other.vol` |

### 为什么这么隔离不会互相污染？
1. **防火墙与网络栈完全独立**：
   * 在原厂 `5.4.213` 中，仍运行原有的 `iptables 1.6.2 + ipset + mi-singbox`；
   * 一旦 `kexec` 跳转进 Linux `6.18`，整个内核替换为支持 **`nftables`（`firewall4`）、`/sys/fs/bpf`、`cgroup v2`、`BTF CO-RE`、`tc-bpf`/`clsact`、`XDP`** 的全新 OpenWrt 网络栈，且 LAN 默认维持 `192.168.31.1/24` 并关闭默认硬件流卸载（`flow_offloading=0`），确保 `dae` / `sing-box` eBPF 能直接接管全部 LAN 流量。
2. **配置与状态隔离**：
   * `openwrt/files/lib/preinit/75_rd08_isolated_overlay` 在 6.18 initramfs 阶段挂入 `boot_hook_add initramfs`，挂载 `mtd "other"` 的 UBIFS 卷到 `/mnt/other_vol`，并以 `overlayfs` 仅覆盖 `/etc`（`upperdir=/mnt/other_vol/openwrt/upper/etc`）；
   * 若剩余空间低于 `4 MiB` 或挂载异常，自动降级为纯内存 RAM `/etc` 启动，既保证可正常开机，也保护原厂 `other.vol`。

---

## 2. 安全内存映射与无串口跨重启排障（Flight Recorder + `ramoops`）

实机 `/proc/iomem` 与 `/proc/device-tree/reserved-memory` 校验结果：
* `0x40000000 - 0x49afffff`：原厂 5.4 内核占用；
* `0x49b00000 - 0x562fffff`：高通 TZ / TME / SMEM / U-Boot / WCNSS / MLO / QCN9224 硬件保护保留区（**绝对禁区**）；
* `0x56300000 - 0x7dffffff`：**安全可用 637 MiB 连续物理内存**（`rd08_kexec.ko` 与 `rd08-kexec-load` 双重硬校验所有段必须落在此区间内）：
  * `0x58000000`：`Image`（含内嵌 zstd initramfs）
  * `0x5c000000`：`rd08.dtb`（自动跳过 `Image` header 中声明的 `.bss` 占用区 `image_size`）
* `0x7e000000 - 0x7e0fffff`（`1 MiB`）：专属保留给 Linux 6.18 的 **`pstore/ramoops` (`no-map`)**，记录内核早期 console 与 panic 栈；
* `0x7e100000 - 0x7e100fff`（`4 KiB`）：**`kexec` 飞行黑匣子 (`kexec_trace`, `no-map`)**。即使跳转在新内核打印第一个 `earlycon` 字符之前就卡死，也能精确分辨死在 Stage-1 `device_shutdown()`、`syscore_shutdown()`、`gic_cpu_if_down()`、还是 MMU-off 汇编搬运的哪一步，并回传 `bytes_copied` 与目标地址魔数；
* `0x7e4f4000 - 0x7f6fffff`：保留给原厂上层固件缓冲区，不触碰。

---

## 3. 四层防变砖、防脚本 Bug 与强制断电恢复机制

1. **物理层（防永久变砖）**：全程零刷写 `0:SBL1`、`0:APPSBL` 与 `rootfs`/`rootfs_1` 分区；任何阶段直接拔掉电源重插，BootROM 和 U-Boot 都只会从只读签名分区启动原厂 MiWiFi。
2. **脚本与模块挂死兜底层（防停网失联）**：`kexec-safe-boot.sh boot-once` 严格分为两阶段：
   * **停网前只读预检**：先依次检查 `Image.gz` 解压、`rd08-kexec-load --dry-run`、`insmod rd08_kexec.ko`、`/dev/rd08_kexec` 设备节点；此阶段任意步骤失败都直接退出，原厂网络与 SSH 保持完全不断线。
   * **停网前双保险上锁**：所有预检通过后、在停 `mi-singbox`/Wi-Fi/`rmmod` 之前，先通过 `ubus call system watchdog` 将 KPSS 硬件看门狗设为 90 秒 (`magicclose=false`) 并停止用户态续命，同时注册 BusyBox `EXIT` 陷阱 (`sync; reboot -f`)。`rd08-kexec-load --exec` 失败时亦保留看门狗开启且不写入 `'V'`。因此无论是驱动 unload 内核挂死还是加载器报错，路由器都会在 0–90 秒内硬件复位回原厂。
3. **状态机回退层（防 6.18 启动崩溃/断网循环）**：
   * **Phase 1–3（手动调试期，默认关闭 `auto_boot_enabled`）**：手动执行 `kexec-safe-boot.sh boot-once` 会在 preflight 通过后写入 `kexec_trial`。若 6.18 内核挂死则 90 秒硬件 WDT 自动回原厂；若 6.18 启动到了用户态但 `br-lan` IPv4 或 `dropbear` 60 秒内没起来，[rd08-healthcheck](file:///data0/codes/rd08-kexec-openwrt/openwrt/files/etc/init.d/rd08-healthcheck) 会先把现场快照写入 `/mnt/other_vol/openwrt/state/last_618_diag.log` 并自动 `reboot` 回原厂。任何时刻**拔电 1 次**也会立即回到原厂。
   * **Phase 4（显式执行 `enable-auto` 后的自启期）**：`kexec-safe-boot.sh auto-boot` 在跳转前会先落盘 `kexec_trial` 并开启 **20 秒橙灯慢闪宽限窗**，只有在 6.18 确认 `br-lan`（含 `inet ` 地址）与 `dropbear` 连续稳定 25 秒后才清除 `kexec_trial`。若回退检测到 `kexec_trial` 残留，会自动写入 `auto_boot_disabled` 并永久留在原厂，直到人工执行 `kexec-safe-boot.sh enable-auto`。
4. **物理兜底逃生层（就算 6.18 已经删锁后把 `nftables`/`dae` 配挂了也能恢复）**：
   * **方法 A（任意时候双次断电）**：拔电 -> 重插通电 -> 等待路由器启动进入原厂并看到 **橙灯慢闪**（处于 20 秒自启宽限窗，`kexec_trial` 已写入闪存）-> **立即再次拔电** -> 再通电启动。此时原厂开机检测到 `kexec_trial` 仍存在，立即自动写入 `auto_boot_disabled` 并稳定亮白灯留在原厂，同时原厂 SSH (`192.168.31.1`) 全程在宽限窗内即可连入。
   * **方法 B（按住物理 `Mesh` 键）**：橙灯慢闪 20 秒宽限窗内按住机身背面的 **`Mesh` 键 (`GPIO 16` 低电平)**，脚本实时轮询 `/sys/kernel/debug/gpio` 后立即中止 `kexec`、写入 `auto_boot_disabled` 并切回白灯常亮原厂模式，全程不触发原厂恢复出厂设置（不同于 `Reset` 键）。
   * **方法 C（6.18 内部命令切换）**：在 6.18 内直接执行 `rd08-reboot-stock`，会同时写回 `kexec_trial` 与 `auto_boot_disabled` 后重启回原厂。

---

## 4. 无串口部署验证与排障手册（5 步渐进上机梯子）

### LED 状态语言（无需串口即可一眼判断卡在哪一层）

| 阶段 / 系统状态 | 指示灯表现 | 含义 |
| :--- | :--- | :--- |
| 原厂 `5.4` 稳态 / 回退锁定 | **白灯常亮** | 处于原厂 MiWiFi，`192.168.31.1` SSH 正常 |
| `auto-boot` 20 秒逃生窗 | **橙灯慢闪** (600ms) | `kexec_trial` 已落盘，此时**再拔电**或**按 `Mesh` 键**即锁定回原厂 |
| `kexec` 正在卸载服务并跳转 | **橙灯快闪** (150ms) | 正在执行停网与物理内存跳转 |
| Linux `6.18` `preinit` 已启动 | **橙灯常亮** | **新内核 + initramfs + UBIFS preinit 已成功**；若此后失联可直接判断卡在用户态网络/UCI/dropbear，并查看 `last_618_preinit.log` / `last_618_diag.log` |
| Linux `6.18` 健康就绪 (`25s` 后) | **白灯常亮** | `br-lan` + `dropbear` 均已正常，已清除 `kexec_trial` 锁 |

### 5 步渐进上机步骤（前 3 步零停机零风险）

1. **Step 1 — ABI 只读冒烟测试（零断网）**
   ```sh
   sh /data/other/openwrt-boot/kexec-safe-boot.sh test-abi
   ```
2. **Step 2 — 内存排布 + 温重启 DRAM 持久性探针（零断网）**
   ```sh
   sh /data/other/openwrt-boot/kexec-safe-boot.sh dry-run
   sh /data/other/openwrt-boot/kexec-safe-boot.sh test-persist
   ```
   若想验证 RD08 U-Boot 温重启不清空 `0x7e000000..0x7e101000` DRAM，可先 `reboot` 一次再跑 `dump-log` 确认第 1 节能否看到 `CANARY` (`RD8T`)。
3. **Step 3 — 完整 `.ko` 驱动分配 + 2 MiB idmap 演练（零断网、不停机）**
   ```sh
   sh /data/other/openwrt-boot/kexec-safe-boot.sh kmod-dry-run
   ```
   验证 `alloc_safe_page`、`AT S1E1R`、无重叠检查与 2 MiB idmap 页表构造均正常，并安全卸载模块。
4. **Step 4 — 首次单次跳转试飞**
   ```sh
   sh /data/other/openwrt-boot/kexec-safe-boot.sh boot-once
   ```
   若未连上 6.18：等待最多 60–90 秒自动回原厂（或拔电重插），SSH 回原厂后一条命令拉出全部 4 层黑匣子日志：
   ```sh
   sh /data/other/openwrt-boot/kexec-safe-boot.sh dump-log
   ```
5. **Step 5 — Flight Recorder Stage 故障速查与隔离参数**

| `dump-log` 黑匣子卡住阶段 | 定位结论 | 下一步隔离排查参数 |
| :--- | :--- | :--- |
| 无 `RD8T` 签名 | 未进入 `handle_exec`（停在脚本或 `rd08-kexec-load` 检查），看第 2 节 `last_boot.log` | 检查空间/文件/CPU0 下线情况 |
| `stage=2 (DEV_SHUTDOWN)` | 原厂某个内核驱动（常见为 `qca_ol`/`qca_nss_ppe`）在 `device_shutdown()` 内核卡死 | 重试 `boot-once --skip-dev-shutdown` 或 `--no-rmmod` |
| `stage=3 (SYSCORE)` | `syscore_shutdown()` 卡死 | 重试 `boot-once --skip-syscore`（可叠加 `--skip-dev-shutdown`） |
| `stage=4 (GIC_DOWN)` / `5 (BRANCH_TRAMP)` | 切入物理 idmap 页表或关 MMU 时异常 | 检查 `sctlr_el1` (WXN) 与 `tramp_pa`/`pgd_pa` 对齐 |
| `stage=7 (TRAMP_MMU_OFF)` | MMU 已关，卡在物理页搬运表 | 检查 `copy_table` 与 `rd08-kexec-load` 物理地址区间 |
| `stage=9 (TRAMP_JUMPING)` + `ARMd`/`0xd00dfeed` 正确 | **kexec 100% 跳转成功，问题在新内核 6.18 内部** | 直接看 `dump-log` 第 3 节 `ramoops` `earlycon` 输出 |
| 橙灯转常亮但无 SSH / 60 秒后自启回原厂 | 6.18 内核与 `preinit` 均正常，用户态网络（`QCA8386`/`br-lan`）或 `dropbear` 未起 | 直接看 `dump-log` 第 4 节 `last_618_preinit.log` 与 `last_618_diag.log`（含 `ip link`、`dmesg`、`logread`） |
