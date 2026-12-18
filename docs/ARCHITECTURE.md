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

## 2. 安全内存映射与 `ramoops` 跨重启调试

实机 `/proc/iomem` 与 `/proc/device-tree/reserved-memory` 校验结果：
* `0x40000000 - 0x49afffff`：原厂 5.4 内核占用；
* `0x49b00000 - 0x562fffff`：高通 TZ / TME / SMEM / U-Boot / WCNSS / MLO / QCN9224 硬件保护保留区（**绝对禁区**）；
* `0x56300000 - 0x7dffffff`：**安全可用 637 MiB 连续物理内存**（`rd08_kexec.ko` 与 `rd08-kexec-load` 双重硬校验所有段必须落在此区间内）：
  * `0x58000000`：`Image`（含内嵌 zstd initramfs）
  * `0x5c000000`：`rd08.dtb`（自动跳过 `Image` header 中声明的 `.bss` 占用区 `image_size`）
* `0x7e000000 - 0x7e0fffff`（`1 MiB`）：专属保留给 Linux 6.18 的 **`pstore/ramoops` (`no-map`)**，记录内核早期 console 与 panic 栈；
* `0x7e4f4000 - 0x7f6fffff`：保留给原厂上层固件缓冲区，不触碰。

---

## 3. 四层防变砖、防脚本 Bug 与强制断电恢复机制

1. **物理层（防永久变砖）**：全程零刷写 `0:SBL1`、`0:APPSBL` 与 `rootfs`/`rootfs_1` 分区；任何阶段直接拔掉电源重插，BootROM 和 U-Boot 都只会从只读签名分区启动原厂 MiWiFi。
2. **脚本与模块挂死兜底层（防停网失联）**：`kexec-safe-boot.sh boot-once` 严格分为两阶段：
   * **停网前只读预检**：先依次检查 `Image.gz` 解压、`rd08-kexec-load --dry-run`、`insmod rd08_kexec.ko`、`/dev/rd08_kexec` 设备节点；此阶段任意步骤失败都直接退出，原厂网络与 SSH 保持完全不断线。
   * **停网前双保险上锁**：所有预检通过后、在停 `mi-singbox`/Wi-Fi/`rmmod` 之前，先通过 `ubus call system watchdog` 将 KPSS 硬件看门狗设为 90 秒 (`magicclose=false`) 并停止用户态续命，同时注册 BusyBox `EXIT` 陷阱 (`sync; reboot -f`)。`rd08-kexec-load --exec` 失败时亦保留看门狗开启且不写入 `'V'`。因此无论是驱动 unload 内核挂死还是加载器报错，路由器都会在 0–90 秒内硬件复位回原厂。
3. **状态机回退层（防 6.18 启动崩溃循环）**：
   * **Phase 1–3（手动调试期，默认关闭 `auto_boot_enabled`）**：仅手动执行 `kexec-safe-boot.sh boot-once`；任何时刻**拔电 1 次**通电即回到原厂 MiWiFi，随后可执行 `kexec-safe-boot.sh dump-log` 从 `0x7e000000` 读取 6.18 `ramoops` 崩溃日志。
   * **Phase 4（显式执行 `enable-auto` 后的自启期）**：`kexec-safe-boot.sh auto-boot` 在跳转前会先落盘 `kexec_trial` 并开启 **20 秒橙灯慢闪宽限窗**，只有在 6.18 的 `rd08-healthcheck` 确认 `br-lan (192.168.31.1)` 与 `dropbear` 连续稳定 25 秒后才清除 `kexec_trial`。若回退检测到 `kexec_trial` 残留，会自动写入 `auto_boot_disabled` 并永久留在原厂，直到人工执行 `kexec-safe-boot.sh enable-auto`。
4. **物理兜底逃生层（就算 6.18 已经删锁后把 `nftables`/`dae` 配挂了也能恢复）**：
   * **方法 A（任意时候双次断电）**：拔电 -> 重插通电 -> 等待路由器启动进入原厂并看到 **橙灯慢闪**（处于 20 秒自启宽限窗，`kexec_trial` 已写入闪存）-> **立即再次拔电** -> 再通电启动。此时原厂开机检测到 `kexec_trial` 仍存在，立即自动写入 `auto_boot_disabled` 并稳定亮白灯留在原厂，同时原厂 SSH (`192.168.31.1`) 全程在宽限窗内即可连入。
   * **方法 B（按住物理 `Mesh` 键）**：橙灯慢闪 20 秒宽限窗内按住机身背面的 **`Mesh` 键 (`GPIO 16` 低电平)**，脚本实时轮询 `/sys/kernel/debug/gpio` 后立即中止 `kexec`、写入 `auto_boot_disabled` 并切回白灯常亮原厂模式，全程不触发原厂恢复出厂设置（不同于 `Reset` 键）。
   * **方法 C（6.18 内部命令切换）**：在 6.18 内直接执行 `rd08-reboot-stock`，会同时写回 `kexec_trial` 与 `auto_boot_disabled` 后重启回原厂。

---

## 4. 后续上机运行阶段（当你想开始测试时）

1. **Phase 2（不断网只读验证模块 ABI）**：将 `dist/abi_test.ko` 与 `scripts/kexec-safe-boot.sh` 拷入路由器 `/data/other/openwrt-boot/`，执行：
   ```sh
   sh /data/other/openwrt-boot/kexec-safe-boot.sh test-abi
   ```
   观察 `dmesg` 是否输出 `EL=1`、`TCR`、`MAIR` 与符号地址，并干净 `rmmod`。
2. **Phase 3（首次单次手动跳转试飞）**：将云端或本地编出的 `Image.gz`、`rd08.dtb` 连同 `dist/rd08_kexec.ko`、`dist/rd08-kexec-load`、`dist/ramoops-dump` 放入 `/data/other/openwrt-boot/`，先做内存布局预演再执行单次跳转：
   ```sh
   sh /data/other/openwrt-boot/kexec-safe-boot.sh dry-run
   sh /data/other/openwrt-boot/kexec-safe-boot.sh boot-once
   ```
   * 成功：橙灯闪烁后转为白灯常亮，SSH 连回 `192.168.31.1` 即是 Linux 6.18 OpenWrt（可执行 `uname -a`、`ls /sys/kernel/btf/vmlinux`、`nft list ruleset`、`dae --version` 验证）。
   * 失败：等待 ~90 秒路由器自动重启回原厂 5.4，SSH 上去执行 `sh /data/other/openwrt-boot/kexec-safe-boot.sh dump-log` 获取 6.18 内核输出。
