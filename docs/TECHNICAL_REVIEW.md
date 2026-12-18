# RD08 (`BE6500 Pro`) kexec Linux 6.18 工程技术综述与 Code Review 导览

本文档面向参与本仓库审阅的工程师 / LLM Reviewer（Claude），汇总 **小米路由器 BE6500 Pro (`RD08`)** 零改分区 `kexec` 热引导方案的**硬件取证数据、方案选型依据、代码架构、实机 Bring-Up 排障记录**，以及 **7 项需重点审查的高风险底层技术点**。

> **安全边界提示**：本文档与仓库代码**严格不包含**任何实机凭据（路由器 SSH 密码、个人 Wi-Fi SSID/PSK、PPPoE 账号密码、私密 MAC 或 `/etc/shadow` 哈希）。实机配置迁移由 [scripts/seed-stock-config.sh](../scripts/seed-stock-config.sh) 在路由器本地以 `0600` 权限单独落盘。

---

## 1. 项目目标与当前状态

* **目标设备**：Xiaomi Router BE6500 Pro（内部硬件代号 **`RD08`**，Qualcomm **IPQ5322** 四核 Cortex-A53 @ 1.5 GHz，1 GiB DRAM，512 MiB SPI-NAND，无 USB 接口）。
* **整体方案**：
  * **Stage-1（永不变砖底座）**：保留原厂签名 MiWiFi `5.4.213` 作为不可变启动器，利用其 `CONFIG_MODULES=y` 且 `CONFIG_MODULE_SIG=n`、`CONFIG_MODVERSIONS=n` 的内核模块机制，加载 freestanding `.ko`（[kmod/rd08_kexec.c](../kmod/rd08_kexec.c)）与静态用户态加载器（[tools/rd08-kexec-load.c](../tools/rd08-kexec-load.c)），在物理内存中热引导 **ImmortalWrt Linux 6.18**。
  * **Stage-2（Linux 6.18 + 完全隔离状态）**：开启完整 `CONFIG_DEBUG_INFO_BTF`、`eBPF` / `CO-RE` / `cgroup bpf` / `tc-bpf` / `XDP` 与 `nftables`（`firewall4`），通过 [openwrt/files/lib/preinit/75_rd08_isolated_overlay](../openwrt/files/lib/preinit/75_rd08_isolated_overlay) 将未加密 `mtd28`（`other` -> `/mnt/other_vol/openwrt/`）以 `overlayfs` 仅挂载到 `/etc`，全程不触碰原厂 `other.vol` 或任何引导/系统分区。
  * **配套代理分支**：[`KiriKira/mibox`](https://github.com/KiriKira/mibox) 的 `feat/ebpf-openwrt618` 分支（已同步提交 `04ebdbb`，GitHub Actions 构建通过，将在 Linux 6.18 稳定启动后进行 Stage-2 部署）。
* **当前工程状态**：
  * GitHub Actions Run `#50277994993` 已产出现代化 6.18 镜像包（`Image.gz` `28,061,572 B`，`rd08.dtb` `30,762 B`，包含 `ath12k`、Wi-Fi 校准热插拔、PPPoE、`qcom,kpss-wdt`、`ramoops`、`firewall4`、`BTF`、`bpftool-minimal`），已校验 SHA256 并暂存至路由器 `/data/other/openwrt-boot/`。
  * 实机 `seed-stock-config.sh` 已提取原厂 2.4G/5G Wi-Fi、PPPoE 与 root 口令哈希至路由器隔离目录 `/data/other_vol/openwrt/data/seed/`（`drwx------` / `0600`），并生成 6.18 首次启动自动导入脚本。
  * 经第 2 次试飞挂死暴露 KPSS 看门狗漏洞后，已完成看门狗硬联锁与低地址飞行黑匣子加固（提交 `9d84f05`..`721d526`）。
  * 本机 `make test`（8/8 项全通过）与实机零停机 `host/rd08-bringup.py preflight`（5/5 项全通过）均为绿灯；**目前路由器处于干净的原厂 `5.4.213` 稳态**，等待代码 Review 后再进行下一次带 30 秒硬件看门狗保护的 `boot-once` 测试。

---

## 2. 为什么不走第三方 U-Boot 或直接刷 `rootfs_1`（实机取证 + 公开社区证据）

1. **硬件代号区分（避免与标准版混淆）**：
   * **BE6500 Pro = `RD08`**（IPQ5322，1 GiB RAM，内置蓝牙/中枢网关）。
   * **BE6500 标准版 = `RN02`**（IPQ5312，512 MiB RAM，外置天线）。
   * **BE3600 国际版 = `RN06`**（国行 `RD15`）；**BE3600 Pro 有线版 5/8 口**（IPQ5300）。
2. **实机 Secure Boot 取证（[README.md](../README.md)）**：
   * 实机 `/proc/xiaoqiang/secboot_enable = 1`，高通硬件熔丝已烧断。
   * `0:SBL1`、`0:APPSBL`（U-Boot）、`kernel` 分区均由 `GENERAL MIWIFI ROOT CA` 执行签名校验。
3. **公开社区证据**：
   * [`VIKINGYFY/immortalwrt`](https://github.com/VIKINGYFY/immortalwrt)（`owrt` 分支）、[`1980490718/u-boot-2016`](https://github.com/1980490718/u-boot-2016)、[`chenxin527/uboot-qsdk12.5-build`](https://github.com/chenxin527/uboot-qsdk12.5-build) 均支持无锁的 `BE6500 (RN02)` 等机型，**均不支持 `BE6500 Pro (RD08)`**。
   * [`1980490718/u-boot-2016#13`](https://github.com/1980490718/u-boot-2016/issues/13) 与 [`chenxin527/uboot-qsdk12.5-build#5`](https://github.com/chenxin527/uboot-qsdk12.5-build/issues/5) 明确警示：**高通 IPQ53xx 开启 Secure Boot 后强刷任何第三方 U-Boot 100% 变砖**。
   * [`VIKINGYFY/immortalwrt#241`](https://github.com/VIKINGYFY/immortalwrt/issues/241) 证实：即便在 `qfprom0/authenticate = 0` 的无锁 `RN02` 上，向 `rootfs_1` 写入 OpenWrt `factory.ubi` 并切换 `flag_boot_rootfs=1`，原厂 U-Boot（`bootcmd=bootmiwifi`）仍会校验失败并自动回退原厂。
4. **唯一可行且零变砖风险的缺口**：原厂 `5.4.213` 内核虽启用硬签名引导，但未开启 `CONFIG_MODULE_SIG` 和 `CONFIG_MODVERSIONS`，允许在已获取持久化 SSH 后由内存完成阶段二热引导。

---

## 3. 实机 `5.4.213` 内核 ABI、寄存器与内存/看门狗取证数据

### 3.1 Freestanding 内核模块 ABI（[kmod/mi54_mod_abi.h](../kmod/mi54_mod_abi.h)）

针对实机 `/lib/modules/5.4.213/{bootconfig,fuse,x_tables}.ko` 反汇编与重定位核验，并用 `_Static_assert` + [tests/verify_kmod_abi.py](../tests/verify_kmod_abi.py) 在编译期与 CI/本地测试期双重校验：

* `vermagic`: `5.4.213 SMP preempt mod_unload aarch64`（`gcc 7.5.0`，`CONFIG_MODVERSIONS=n`，`CONFIG_MODULE_SIG=n`）
* `sizeof(struct module) == 0x300`：`name = +0x18`，`init = +0x150`，`exit = +0x2c0`
* `sizeof(struct file_operations) == 0x108`：`unlocked_ioctl = +0x50`，`open = +0x70`，`release = +0x80`
* `sizeof(struct miscdevice) == 0x50`：`minor = +0x00`，`name = +0x08`，`fops = +0x10`
* 编译禁止依赖标准头文件与浮空重定位（验证 `.text.trampoline` 重定位数为 `0`）。

### 3.2 实机 EL1 状态与内核防护特性（`abi_test.ko` 实测）

* **EL1 系统寄存器**（`test-abi` 输出）：
  * `CurrentEL = 4 (EL=1)`（未切 EL2）
  * `SCTLR_EL1 = 0x34d4d91d`
  * `TCR_EL1 = 0x32b5593519`（`T0SZ=25`, `T1SZ=25`, `EPD0=0`, `TG0=0 (4KB)`, 注意 bit 22 `A1=1` / ASID 配置）
  * `MAIR_EL1 = 0xbbff440c0400`（AttrIdx 4 = `0x44` Normal Non-Cacheable？**请 Reviewer 在 R2 重点核实 `AttrIndx=4` 与 `0xff` 所在索引**！）
  * `TTBR0_EL1 = 0x40ab1000`（停靠于 `reserved_ttbr0`）
  * `TTBR1_EL1 = 0x40ab2000`
* **软件 PAN (`CONFIG_ARM64_SW_TTBR0_PAN=y`)**：
  * `EL0 -> EL1` 入口将 `TTBR0_EL1` 停靠在 `reserved_ttbr0 = (TTBR1 & ~ASID) - 0x1000 = 0x40ab1000`。
  * `current->thread_info.addr_limit` 位于 `[sp_el0, #8]`（实测 `0x7fffffffff`）；`user_ttbr0` 位于 `[sp_el0, #16]`。
  * 已逐指令比对原厂 `x_tables.ko`，在 `mi54_mod_abi.h` 中封装 `arm64_uaccess_ttbr0_enable()` / `arm64_uaccess_ttbr0_disable()` 与 `mi54_copy_{from,to}_user()`。
* **严格 `/dev/mem` (`CONFIG_STRICT_DEVMEM=y` + `CONFIG_IO_STRICT_DEVMEM=y`)**：
  * 用户态读取 System RAM 会被 `EPERM` 拦截，因此引入只读物理内存回读 ioctl `RD08_KEXEC_IOC_READ_DIAG`（仅限安全诊断物理窗）。

### 3.3 实机物理内存地图（`/proc/iomem`）与 kexec 分段布局

* 实机 `/proc/iomem` 全部 `System RAM` 区间：
  `40000000-49afffff`, `4d300000-4dafffff`, `4ec00000-51dfffff`, `55000000-561fffff`, `56300000-7f6fffff`
* **绝对禁区**：
  * `0x49b00000 - 0x562fffff`：高通 TZ / TME / SMEM / U-Boot / WCNSS / MLO / QCN9224 保留区
  * `0x7e4f4000+`：原厂 5.4 高端保留区及 top-down `memblock` 分配区
  * `0x7f700000 - 0x7fffffff`：`dma_pool1@1`（9 MiB `no-map`）
* **当前 kexec 安全窗口（`0x56300000 .. 0x7e000000`）与 `preflight` 实测布局**：
  * `0x57f00000` (4 KiB)：主飞行黑匣子 `RD08_TRACE_LOW_PHYS_ADDR`（紧邻内核入口下方，避开原厂 top-down memblock 踩踏）
  * `0x58000000` (`41,117,704 B`，即 `0x2736808`)：解压后的 Linux 6.18 `Image`（含内嵌 zstd initramfs，`text_offset=0x0`）
  * `0x5a800000` (`30,872 B`，由 `rd08-kexec-load` 自动按 2 MiB 对齐置于 `kernel + image_size` 之后)：已修补 `/chosen` (`bootargs`) 的 `rd08.dtb`
  * `0x7e000000 - 0x7e0fffff` (1 MiB)：`ramoops` (`no-map` in 6.18 DTS)
  * `0x7e100000 - 0x7e100fff` (4 KiB)：旧版高位黑匣子（保留兼容只读回读）

### 3.4 KPSS 硬件看门狗取证（`qcom,kpss-wdt` @ `0x0b017000`）

* 寄存器偏移（[include/rd08_kexec_uapi.h](../include/rd08_kexec_uapi.h)）：`WDT_RST = +0x04`，`WDT_EN = +0x08`，`WDT_STS = +0x0c`，`WDT_BARK = +0x10`，`WDT_BITE = +0x14`。
* `kmod-dry-run` 实机 MMIO 探测：`EN=0x1 STS=0xee6e BARK=0xe2900 BITE=0xea600`。
* 反推时钟：`0xe2900 = 928,000 = 29 * 32000`，`0xea600 = 960,000 = 30 * 32000`（`32 kHz` 计数，硬件上限 `32s`）。原厂 `procd` 默认配置为 `timeout=30, frequency=5, magicclose=false`。

---

## 4. 代码结构与 Review 导览表

| 文件 | 职责与当前关键逻辑 | 重点看点 |
| :--- | :--- | :--- |
| [include/rd08_kexec_uapi.h](../include/rd08_kexec_uapi.h) | 内核/用户态共享结构体、安全 PA 边界、`RD08_TRACE_*` 与看门狗偏移 | `RD08_TRACE_LOW_PHYS_ADDR` (`0x57f00000`) 与 ioctl 定义 |
| [kmod/mi54_mod_abi.h](../kmod/mi54_mod_abi.h) | 5.4.213 freestanding `.ko` ABI 垫片、`AT S1E1R` 硬件翻译、`SW_TTBR0_PAN` uaccess 包装 | **R7**：`mi54_uaccess_begin` / `arm64_uaccess_ttbr0_{enable,disable}` 抢占安全性 |
| [kmod/rd08_kexec.c](../kmod/rd08_kexec.c) | 分配防重叠页、`handle_exec` 关设备/看门狗联锁/构造 2 MiB idmap/跳 trampoline、`READ_DIAG` | **R2/R3/R4**：idmap 页表属性、`device_shutdown` 与 WDT 重激活 |
| [kmod/arm64_trampoline.S](../kmod/arm64_trampoline.S) | 关 MMU & Caches -> `tlbi vmalle1` -> 物理搬运 `copy_table` -> `dc civac` -> `ic iallu` -> `br x21` | **R1（疑似严重 Bug）**：关缓存后 copy 再 `dc civac` 的脏行回写风险 |
| [kmod/abi_test.c](../kmod/abi_test.c) | 只读 EL1 寄存器 / `SW_PAN` 偏移 / `kallsyms` 探测模块 | 已实机验证通过 |
| [tools/rd08-kexec-load.c](../tools/rd08-kexec-load.c) | 解析 ARM64 `Image`、`fdt_patch`、检查 `/proc/iomem`、下线 CPU1–3、驱动 `/dev/rd08_kexec` | `validate_pa_range`、`ensure_single_cpu0`、分步 `[loader]` 日志 |
| [tools/fdt_patch.c](../tools/fdt_patch.c) / [.h](../tools/fdt_patch.h) | 无外置库二进制 FDT `/chosen` (`bootargs`, `initrd`) 修补器 | 已通过本机单元测试 |
| [tools/ramoops-dump.c](../tools/ramoops-dump.c) | 读取 `RD08_TRACE` 与 `ramoops` (`DBGC`)，支持 `/dev/mem` 失败自动回退 `RD08_KEXEC_IOC_READ_DIAG` | 已在实机 `test-persist` 验证 |
| [scripts/kexec-safe-boot.sh](../scripts/kexec-safe-boot.sh) | 路由器端总控：`status`/`test-abi`/`test-persist`/`kmod-dry-run`/`boot-once`/`auto-boot`/`dump-log` | WDT 设为 30s、持久化 `$LAST_BOOT_LOG`、双层回退状态机 |
| [scripts/seed-stock-config.sh](../scripts/seed-stock-config.sh) | 从原厂 UCI/shadow 提取配置到 `/data/other_vol/openwrt/data/seed/` 并生成 6.18 导入钩子 | 敏感数据本地 `0600` 隔离，绝不进 Git |
| [host/rd08-bringup.py](../host/rd08-bringup.py) | 宿主机 pure-Python SSHv2 编排器（绕过无 UID 1000 `/etc/passwd` 导致的系统 `ssh` 报错） | `fetch` / `stage` / `preflight` / `boot-once` / `verify-618` |
| [openwrt/dts/ipq5322-xiaomi-be6500-pro.dts](../openwrt/dts/ipq5322-xiaomi-be6500-pro.dts) | 6.18 移植 DTS：1 GiB RAM、`ramoops@7e000000`、`kexec_trace@7e100000`、LED/按键/QCA8386/ath12k | **R5**：核对所有原厂 reserved-memory 区域覆盖是否完整 |
| [openwrt/files/lib/preinit/75_rd08_isolated_overlay](../openwrt/files/lib/preinit/75_rd08_isolated_overlay) | 6.18 preinit 挂载 `mtd28` UBIFS 并仅对 `/etc` 叠加 `overlayfs` | **R6**：6.18 与 5.4 共用同一个 UBIFS 卷读写兼容性 |
| [openwrt/files/etc/init.d/rd08-healthcheck](../openwrt/files/etc/init.d/rd08-healthcheck) | 6.18 启动后检查 `br-lan` IPv4 + `dropbear`（60s 超时回退，稳定 25s 后清 `kexec_trial`） | 与 Stage-1 回退状态机联动 |
| [tests/*](../tests/) | `verify_kmod_abi.py`、`test_fdt_patch.c`、`test_ramoops_dump.py`、`test_kexec_dryrun.py`、`test_safe_boot.py`、`test_bringup_cli.py` | `make test` 全绿 |

---

## 5. 实机 Bring-Up 踩坑与已落地修复（Commit `4229100`..`721d526`）

1. **隔离配置提取（`4229100`：`scripts/seed-stock-config.sh`）**：
   * 在不修改 `Image.gz` 的前提下，将原厂 2.4G/5G Wi-Fi、WAN PPPoE 与 `root` 口令哈希安全落盘到路由器本地 `0600` 文件，并在 `upper/etc/uci-defaults/` 与 `hotplug.d/ieee80211/` 生成幂等导入脚本，BusyBox `ash -n` 与 `awk ENVIRON` 已实机验证。
2. **`CONFIG_STRICT_DEVMEM=y` 拦截 `/dev/mem`（`9d84f05`）**：
   * 现象：`test-persist` 的 `mmap(/dev/mem PROT_WRITE)` 报错 `Operation not permitted`。
   * 修复：在 `rd08_kexec.ko` 新增只读 `RD08_KEXEC_IOC_READ_DIAG`（仅允许 `0x57f00000` 和 `0x7e000000..0x7e101000`），`ramoops-dump` 自动回退该 ioctl；`test-persist` 改为全只读校验，绝不直接改写未保留内存。
3. **`CONFIG_ARM64_SW_TTBR0_PAN=y` 导致内核态死循环（`7a8efaf`）**：
   * 现象：首次运行 `test-persist` 导致进程 `ramoops-dump` 持续处于内核页表异常自旋（`min_flt=182M`），`rd08_kexec` 引用计数卡在 `1`。
   * 根因：原厂 `5.4.213` 启用了软件 TTBR0 PAN，所有 EL0->EL1 期间 `TTBR0_EL1` 均指向 `reserved_ttbr0 (0x40ab1000)`；直接调用 `__arch_copy_{from,to}_user` 访问用户指针会持续触发 L0 翻译错误却未触发恢复路径。
   * 修复：反汇编原厂 `/lib/modules/5.4.213/x_tables.ko` 提取精确寄存器切换序列，实现 `mi54_copy_{from,to}_user()`。
4. **Trial #1（22:41）：约 `2m12s` 自动回退原厂 5.4，黑匣子丢失（`7b10376`）**：
   * 现象：回到原厂 `5.4.213` 后发现 `0x7e100000` 读出魔数 `0x57ac6e9d`（`STACK_END_MAGIC`），且 `/tmp` 下日志丢失。
   * 根因：原厂 `5.4.213` 启动时采用 top-down `memblock` 分配，在 `0x7e4f4000` 之下从高向低分配内核栈恰好覆盖了 `0x7e100000`。
   * 修复：将主黑匣子迁至低地址 `0x57f00000`（紧挨 `0x58000000` 内核入口之下），`rd08-kexec-load --exec`  stdout/stderr 直接落盘至 `/data/other_vol/openwrt/state/last_boot.log`，DTB 对齐改为 2 MiB (`0x5a800000`)，默认 WDT 超时调为 `30s`。
5. **Trial #2（22:51）：永久卡死至手动拔电，看门狗未能触发复位（`721d526`）**：
   * 现象：重启后从持久化 `last_boot.log` 看到停在 `step 4: calling RD08_KEXEC_IOC_EXEC...`，无 `last_618_preinit.log`。更关键的是路由器**未自动重启**，必须人工物理断电恢复。
   * 根因：`kexec-safe-boot.sh` 曾调用 `ubus call system watchdog '{"stop": true}'` 试图“冻结超时”；且 `qcom_wdt` 驱动在 `device_shutdown()` 时也会关闭看门狗，而旧版 `ping_kpss_watchdog_mapped()` 仅在 `WDT_EN & 1` 时喂狗，导致 **KPSS WDT 全程处于关闭状态**，一旦 `handle_exec()` 或早期 6.18 卡死便彻底失联。
   * 修复：删除 `watchdog stop:true`；在 `handle_exec()` 中于 `device_shutdown()` **之前**强制 `ioremap(0x0b017000)` 写回 `WDT_EN |= 1` 与 `WDT_RST = 1` 并**回读校验**（若失败直接返回 `-ENODEV`/`-EIO` 中止，绝不静默冒险），在 `syscore_shutdown()` **之后**再次**无条件**重激活并踢狗；同步增加 `kmod-dry-run` 阶段只读读取 WDT 寄存器与 `0x57f00000` 线性映射验证。实机 `preflight` 5/5 全部通过。

---

## 6. 请 Claude 重点审查的 7 个高风险技术点（Review Checklist）

请在 Review 现有代码时，优先帮我们逐条核查以下 7 个底层的正确性与边界条件：

### R1 [Critical — 疑似真实 Bug] `arm64_trampoline.S` 关缓存搬运后执行 `dc civac` 的脏行覆盖风险
* **位置**：[kmod/arm64_trampoline.S:L40-L101](../kmod/arm64_trampoline.S#L40-L101)、L122-L129，以及 [kmod/rd08_kexec.c:L577-L586](../kmod/rd08_kexec.c#L577-L586)
* **问题描述**：
  * `rd08_kexec.c` 在跳转前仅对 **源页**（`payload_pages`, `table_pages`, `tramp_va`, `pgd_va`, `pmd_va`）执行了 `inline_flush_dcache_range()`，**并未**对目标物理区间 `[0x58000000, 0x5a808000)` 执行清理/无效化。
  * 进入 `rd08_arm64_trampoline_start` 后，第 41–46 行立即清除 `SCTLR_EL1` 的 `M | C | I`（禁用 MMU 和 D/I-Cache）。此时 L1/L2 D-Cache 中**可能仍残留原厂 5.4 页缓存/slab/网络缓冲留下的针对 `0x58000000..` 物理页的 dirty cache lines**！
  * 随后 `.Lcopy_qword` 在 `SCTLR.C = 0`（内存按 Non-cacheable/Device 直接写回 DRAM）下把新 Linux 6.18 `Image` 与 DTB 写入 DRAM；紧接着 `.Lflush_dst`（第 95 行）调用的是 **`dc civac`（Clean AND Invalidate by VA to PoC）**！
  * 若 L1/L2 中对某个 `dst_pa` 存在旧的 dirty cache line，**`dc civac` 会先 Clean（把 5.4 遗留脏数据从缓存写回 DRAM），直接把刚拷贝进 DRAM 的新内核字节覆盖破坏**！第 125 行的 `.Lflush_trace` 对 `0x57f00000` 同样使用了 `dc civac`。
* **请 Reviewer 确认**：
  1. 是否必须在跳转前（`M=1, C=1` 或关 C 前）或拷贝前先对目标物理范围做 Clean+Invalidate / 整核 `dcsw` 清理，并将拷贝后的 `.Lflush_dst` 与 `.Lflush_trace` 改为 **`dc ivac`**（仅 Invalidate，确保绝不 Clean 回写旧脏行；同时保证拷贝目标按 `dcache_linesize` 对齐以免误伤同 cache line 邻近数据）？
  2. 此外，是否需注意集群内 L2 Cache（Cortex-A53 为共享 L2，CPU1–3 已通过 `/sys/devices/system/cpu/cpu*/online = 0` PSCI `CPU_OFF` 下线）：次核下线时内核正常会清 L1，但主核 CPU0 的 L1 与共享 L2 在关 `SCTLR.C` 时若仍持有有效脏行，不清理直接切换为 non-coherent 写入是否极易触发数据损坏？

### R2 [High] 2 MiB IDMAP 页表属性、`MAIR_EL1` 索引与 `TCR_EL1` 切换序列
* **位置**：[kmod/rd08_kexec.c:L464-L478](../kmod/rd08_kexec.c#L464-L478) 及 [L587-L615](../kmod/rd08_kexec.c#L587-L615)
* **问题描述**：
  * 实机 `abi_test.ko` 读出 `MAIR_EL1 = 0xbbff440c0400`、`TCR_EL1 = 0x32b5593519`、`SCTLR_EL1 = 0x34d4d91d`。
  * 解析实机 `MAIR_EL1 = 0x0000_bbff_440c_0400`（每字节对应一个 `AttrIndx`）：
    * `Attr0 = 0x00` (Device-nGnRnE)
    * `Attr1 = 0x04` (Device-nGnRE)
    * `Attr2 = 0x0c` (Device-GRE)
    * `Attr3 = 0x44` (Normal, Inner/Outer Non-Cacheable!)
    * `Attr4 = 0xff` (Normal, Inner/Outer Write-Back Non-Transient R/W Allocate!)
    * `Attr5 = 0xbb` (Normal, Write-Through / RA)
  * 请核对上表字节序号（`0x00`, `0x04`, `0x0c`, `0x44`, `0xff`, `0xbb` -> index 0..5）是否准确无误，确认 `sect_attr` 中 `(4ULL << 2)` 是否确实命中 Normal WB (`0xff`)，以及 `AP[2]=1` (`(1ULL << 7)`，EL1 只读，防 `SCTLR.WXN` 不可执行)、`SH=3`、`AF=1`、`UXN=1`、`PXN=0` 在 `TTBR0_EL1` 切换中是否完全合规。
  * 另外 `TCR_EL1 = 0x32b5593519` 含有 bit 22 (`A1=1`, TTBR1 提供 ASID)、`TG1=2`、`IPS=2` (40-bit PA) 等字段；第 594–603 行清除了 `EPD0 (bit 7)`、`T0SZ (bits 5:0)`、`TG0 (bits 15:14)` 并置 `T0SZ=25`。请审查在 `CONFIG_ARM64_SW_TTBR0_PAN=y` 且开启抢占/中断已屏蔽 (`daifset #0xf`) 状态下，先清 `SCTLR.WXN` -> 写 `TTBR0_EL1` -> 修改 `TCR_EL1` -> `isb; tlbi vmalle1; dsb sy; isb` -> `br` 到 `tramp_pa` 的顺序是否存在任何微架构窗口冒险（如 ASID/CnP/HPD 字段、或 `tramp_pa` 与 `SCTLR_EL1` 内核线性映射 VA 是否完全无冲突）。

### R3 [High] Trial #2 卡死原因与 `--skip-dev-shutdown` 遗留硬件状态风险
* **位置**：[kmod/rd08_kexec.c:L557-L575](../kmod/rd08_kexec.c#L557-L575) 与 [scripts/kexec-safe-boot.sh:L231-L261](../scripts/kexec-safe-boot.sh#L231-L261)
* **需要审查**：
  * Trial #2 停在 `calling RD08_KEXEC_IOC_EXEC...`（已确认当时 `last_618_preinit.log` 不存在，但尚无法区分当时是卡死在 `device_shutdown()`，还是已经跳进 trampoline 后因 R1 缓存踩踏而死在跳转后，因为当时还没启用 `0x57f00000` 低地址黑匣子且 WDT 被关闭）。
  * 后续若测试 `--skip-dev-shutdown`（或标准流程仅靠 `quiesce_stock_services` 卸载部分模块），哪些原厂外设在未经过完整 `device_shutdown()` 时会对 Linux 6.18 造成破坏或诱发内核异常：
    * IPQ5322 Q6 / WCNSS (`ipq_cnss2` / remoteproc) DMA engine 或共享 SMEM/MHI 区域；
    * PPE / EDMA 网络引擎（是否即使 `rmmod` 失败，DMA 仍在向旧内核物理页写入收包，导致覆写 `0x58000000+`？）；
    * ARM Generic Timer（`CNTP_CTL_EL0` / `CNTV_CTL_EL0`）、GIC Distributor 未 quiesce 的 SPI / PPI pending 状态；
    * 关 `device_shutdown()` 时若跳过了驱动 `shutdown()`，是否应在 `rd08_kexec.c` 中手动抑制定时器 (`CNTP_CTL_EL0=0`, `CNTV_CTL_EL0=0`) 及清理 GICD 中断使能 (`GICD_ICENABLER`)？

### R4 [High] KPSS 硬件看门狗 30 秒接管窗口与时钟精度
* **位置**：[kmod/rd08_kexec.c:L306-L375](../kmod/rd08_kexec.c#L306-L375) 及 [L511-L570](../kmod/rd08_kexec.c#L511-L570)
* **需要审查**：
  * 实机探测 WDT 为 32,000 Hz（`BARK=0xe2900`, `BITE=0xea600`），而 `arm_kpss_watchdog_mapped()` 在 `bite_ticks == 0` 兜底路径写的是 `32768U`（仅 ~2.4% 偏差，通常从实机寄存器读取 `orig_bark`/`orig_bite` 保持 30s）。
  * 更重要的是：**30 秒窗口足够 Linux 6.18 解压/初始化并喂狗吗？**
    * `openwrt-6.18.config` 产出的是带内置 zstd initramfs 的未压缩 `Image`（kexec 时内核直接入口解压 initramfs cpio.zst），在 1.5 GHz 四核 A53 上内核到 `procd` 接管 `/dev/watchdog0` 通常需要几秒，但请审查在 ImmortalWrt 6.18 中 `CONFIG_QCOM_WDT` 是编译为 built-in (`=y`) 还是模块 (`=m`)；若在 initramfs 启动 `procd` 前超出 30s，硬件会在未进入用户态前提前复位回原厂 5.4。
  * 另外检查 `map_kpss_watchdog()` 手工构造的页表属性 `prot_dev_ngnre`（第 310–312 行）：传给内核 `__ioremap(0x0b017000, PAGE_SIZE, prot)`，请核对 Linux 5.4 ARM64 `MT_DEVICE_nGnRE` 对应的精确 PTE 位组合是否与原厂 `5.4.213` 一致（目前在实机 `kmod-dry-run` 已成功映射并正确读出 `EN=0x1 STS=0xee6e BARK=0xe2900 BITE=0xea600`，说明读取无异常，但仍建议核对写入与屏障规范）。

### R5 [Medium-High] Linux 6.18 DTS 保留内存与 `0x57f00000` 一致性
* **位置**：[openwrt/dts/ipq5322-xiaomi-be6500-pro.dts](../openwrt/dts/ipq5322-xiaomi-be6500-pro.dts) 及 [openwrt/scripts/apply-rd08-port.sh](../openwrt/scripts/apply-rd08-port.sh)
* **需要审查**：
  * 目前 `dts` 中 `reserved-memory` 显式补充了 `rsvd_vendor@56200000`、`ramoops@7e000000` 和 `kexec_trace@7e100000`，其余靠 `#include "ipq5332-common.dtsi"`。
  * 请结合实机 `/proc/iomem`（`49b00000-562fffff` 多个洞以及 `0x7f700000-0x7fffffff` `dma_pool1@1`）审查：如果 `ipq5332-common.dtsi` 漏掉原厂任意一个 `no-map` 保留区，6.18 内核上线后访问或分配到该物理页，将立即触发 TZ 安全异常或固件踩踏。
  * 此外，`RD08_TRACE_LOW_PHYS_ADDR` 已迁到 **`0x57f00000`**，但当前 DTS 尚未将该 4 KiB 标记为 `no-map`（虽然只要热重启或 WDT 复位回 5.4 时，6.18 尚未覆盖它即可，但若 6.18 成功进入 `preinit` 却后续崩溃/回退，6.18 若将其纳入可用 RAM 就会覆写这 4 KiB 的 `RD8T` 飞行记录）。

### R6 [Medium-High] Linux 6.18 与原厂 `5.4.213` 跨版本读写同一个 UBIFS (`mtd28`) 的安全性
* **位置**：[openwrt/files/lib/preinit/75_rd08_isolated_overlay](../openwrt/files/lib/preinit/75_rd08_isolated_overlay)
* **需要审查**：
  * `mtd28`（`"other"`）上同时存有原厂加密容器 `/data/other_vol/other.vol` 和隔离目录 `/data/other_vol/openwrt/`。
  * 目前 Linux `6.18` 的 preinit 会将该同一 UBI 卷（`ubiX:data`）以 **rw** 方式挂载并作为 `overlayfs` upper/work。
  * 请审查 Linux `6.18` 的 UBIFS 驱动默认开启的格式版本/压缩/xattr/zstd 或恢复日志行为，是否可能在写操作或脏卸载（如看门狗硬复位）后产生原厂 Linux `5.4.213` UBIFS 无法挂载或触发原厂清理的风险；是否建议评估只读/强制 `-o sync` 或单独划卷方案。

### R7 [Medium] `SW_TTBR0_PAN` uaccess 包装器在 `CONFIG_PREEMPT=y` 下的并发与异常边界
* **位置**：[kmod/mi54_mod_abi.h:L218-L332](../kmod/mi54_mod_abi.h#L218-L332)
* **需要审查**：
  * `mi54_uaccess_begin()`（第 275–296 行）先在开中断/可抢占状态下读取 `ttbr1_pa` 与 `ttbr0_pa` 并做合法性检查，随后再调用 `arm64_uaccess_ttbr0_enable()`（内部 `msr daifset, #0x2` 仅关闭 `I` 掩码，从 `sp_el0+16` 恢复用户 `TTBR0_EL1`）。
  * 请核对原厂 `5.4.213`（`SMP PREEMPT`）内核下：在 `__arch_copy_from_user` / `__arch_copy_to_user` 内部发生缺页异常（page fault）或抢占调度时，内核异常向量 `el1_irq` / `el1_da` 会如何处理已临时切开的 `TTBR0_EL1` 与 `TTBR1.ASID`；以及 `mi54_uaccess_begin()` 到 `arm64_uaccess_ttbr0_enable()` 之间若发生抢占或跨核迁移（注意 `rd08-kexec-load` 已绑核 CPU0，但通用 `ioctl READ_DIAG` 未必绑核），是否存在读取旧 CPU 寄存器状态的竞态窗口。
