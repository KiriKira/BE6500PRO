# 从 U-Boot / 内核逆向结果推导的 kexec 风险清单

> 目的：基于一次**独立只读取证**（U-Boot 反汇编、原厂 FDT、`/proc/iomem`、`/proc/config.gz`、内核镜像结构），列出本仓库 Stage-1→Stage-2 热引导路线**可能尚未覆盖**的失效点。
> 本文只提出**猜想与核实方法**，不改动任何现有代码，也不假设现有实现有 bug——每条都标了「如何证伪」。
> 配套证据见 [UBOOT_REVERSE_ENGINEERING.md](UBOOT_REVERSE_ENGINEERING.md)。

> **第二轮 review 更正（2026-12-19）**：R2 结论**撤回**（loader 的 `ensure_single_cpu0()` 已在 EXEC 前经 CPU hotplug 下线 cpu1..7 并校验 `online=="0"`；原建议的 `smp_send_stop()` 是 crash 路径、反而有害）；R4 时间预算说法**收回**（30 s 只约束 6.18 `qcom_wdt` probe，与 initramfs/overlay/uci 无关，也不应建议 disable WDT）；R5 **降级**（`0x484ef000` 是 U-Boot 的 FDT 工作区、`0x40ac0000` 是原厂内核保留，Stage-2 加载在 `0x58000000`，均不涉及）。R1/R3/R4/R8 已在 PR #2 修复。

---

## 0. 摘要

| # | 风险 | 优先级 | 一句话 |
|---|---|---|---|
| R1 | Stage-2 DTB 缺 173 MB 厂商保留内存 | **最高** | `reserved-memory` 只有 3 项；原厂 FDT 有 14 项 |
| R2 | PSCI 走 `smc`，跨 kexec 的 CPU_ON/RESET 依赖 TEE | 高 | secondary cores 与关机路径都可能失败 |
| R3 | PCIe / QCN9224 在 Stage-1 已初始化，未复位 | 高 | ath12k probe 失败 ⇒「内核起来了但没 WiFi」 |
| R4 | KPSS WDT 跨 kexec 未交接 | 中高 | 30 s 后复位，表现与「挂死」无法区分 |
| R5 | 原厂 `/memreserve` 与低端 reserved 区丢失 | 中 | 小概率踩 U-Boot 残留 |
| R6 | Stage-2 依赖 TEE 的驱动（qseecom/rng/efuse） | 中 | 未签名客户端 + TEE 版本不匹配 |
| R7 | clock/power domain、GIC 跨 kexec 残留状态 | 中 | 外设 probe 时拿不到时钟/中断 |

---

## R1. Stage-2 DTB 缺 173 MB 厂商保留内存（最高优先级）

**逆向依据**：原厂 FDT（`/sys/firmware/fdt`，57,344 B）的 `reserved-memory` 有 **14 个节点、合计 174 MB**：

```
tzapp@49B00000              6.0 MB      0x49b00000 - 0x4a100000
uboot@4A100000              4.0 MB      0x4a100000 - 0x4a500000
sbl@4A500000                1.0 MB      0x4a500000 - 0x4a600000
tz@4A600000                 2.0 MB      0x4a600000 - 0x4a800000
smem@4A800000               1.0 MB      0x4a800000 - 0x4a900000
wcnss@4a900000             35.0 MB      0x4a900000 - 0x4cc00000
m3_dump@4cc00000            1.0 MB      0x4cc00000 - 0x4cd00000
q6_etr_dump@1               1.0 MB      0x4cd00000 - 0x4ce00000
q6_caldb_region@4ce00000    5.0 MB      0x4ce00000 - 0x4d300000
mlo_global_mem_0@0x4db00000 17.0 MB      0x4db00000 - 0x4ec00000
qcn9224_pcie0@4ec00000     50.0 MB      0x4ec00000 - 0x51e00000
qcn9224_pcie1@51e00000     50.0 MB      0x51e00000 - 0x55000000
rsvd1@56200000              0.5 MB      0x56200000 - 0x56280000
rsvd2@56280000              0.5 MB      0x56280000 - 0x56300000
```

**现状**：`openwrt/dts/ipq5322-xiaomi-be6500-pro.dts` 的 `reserved-memory` 只有 3 项：

```
rsvd_vendor@56200000   0x56200000 +0x100000    ← 只覆盖 rsvd1+rsvd2
ramoops@7e000000       0x7e000000 +0x100000
kexec_trace@7e100000   0x7e100000 +0x1000
```

**缺口**：`0x49b00000 - 0x56200000`（173 MB）在 Stage-2 里**没有被声明为保留**。

**为什么这是最关键的一条**：`RD08_SAFE_RAM_START = 0x56300000` 只约束**加载器把 kernel/dtb/initrd 放在哪里**，它不进入 Stage-2 内核。Stage-2 启动后 `memblock` 看到的是 DTB 里的 `memory@40000000`（1 GiB）减去 DTB 声明的保留区，于是会把 `0x40000000-0x56200000` 中未被声明的大片区域当**可用内存**，一旦页分配器扩张到这一带，就会直接写坏 TEE / SMEM / WCNSS / QCN9224 的保留区。

这类错误的表现是**不确定位置的随机挂死**，且往往在内存压力上来之后才发生——与「第二次试飞挂死」的形态吻合，但不能据此断定原因，需按下面的方法证伪。

**核实方法**（任选，均不改变原厂状态）：

1. 在 Stage-2 起来后（若能起来）立刻看 `cat /proc/iomem | grep -A2 "System RAM"`：如果 `0x49b00000-0x562fffff` 出现在 System RAM 里，即确认。
2. 或静态检查 Stage-2 的 `/proc/device-tree/reserved-memory/` 节点数量，应为 14（或至少覆盖上表全部区间）。
3. 或把 `Image` 的启动日志里 `Memory: ... available` 与 863 MB（原厂 `MemTotal 883956 kB` 减去保留）对照。

**修法方向**：把原厂 FDT 的 14 个 `reserved-memory` 节点原样搬进 DTS（保留 `no-map`），或由加载器在 patch FDT 时从原厂 FDT 复制该子树。不要手工推算大小。

**附带缺口**（同一原因，优先级更低）：

```
0x7e4f4000 - 0x7f700000   原厂 iomem 里 9 段 reserved（IOMMU/DMA 池，约 18 MB）
0x7f700000 - 0x80000000   dma_pool1（9 MB，no-map）
0x40ac0000 - 0x40b4ffff   576 KB（内核自身保留）
```

---

## R2. PSCI 走 `smc`，跨 kexec 的 CPU_ON / SYSTEM_RESET 依赖 TEE

**逆向依据**：

```
/proc/device-tree/psci/method = smc
CONFIG_ARM_PSCI_FW=y
CONFIG_ARM_PSCI_CPUIDLE is not set
```

**含义**：原厂内核的 CPU 上电、关机、重启全部通过 `SMC` 进 TEE。Stage-1 把控制权交给 Stage-2 后，TEE 仍然活着（这是好事），但 **PSCI 的调用上下文是 TEE 内部状态**，Stage-2 内核并不知道 Stage-1 曾经用过哪些 CPU / 电源域。

**可能表现**：

- secondary cores（`cpu@1..3`）起不来 → Stage-2 只有 1 核在跑，或直接卡在 `smp: Brought up 1 CPUs`
- 关机/重启路径失败 → `reboot` 变成挂死
- 若 Stage-1 没有先把 secondary cores 下线（hotplug off），Stage-2 的 `CPU_ON` 会与仍在 WFI/运行状态的核冲突

**核实方法**：Stage-2 启动日志里 `Brought up N CPUs` 的 N 是否为 4；`cat /sys/devices/system/cpu/online`。

**修法方向**：trampoline 跳转前对 `cpu1..3` 执行 hotplug off；或确认 trampoline 是否已做 PSCI `CPU_OFF`。另外确认 Stage-2 DTB 的 `psci` 节点与 `enable-method` 与原厂一致（`smc`）。

---

## R3. PCIe / QCN9224 在 Stage-1 已初始化且未复位

**逆向依据**：`reserved-memory` 里两块各 50 MB 的 `qcn9224_pcie0@4ec00000` / `qcn9224_pcie1@51e00000`；原厂 iomem 中 `4ec00000-51dfffff` 与 `55000000-561fffff` 是 System RAM 的一部分，说明 PCIe 窗口已由 Stage-1 枚举。

**含义**：Stage-1（原厂 5.4.213）启动时已经把 QCN9224 上电、下载固件、建立 PCIe 链路。kexec 不做设备复位，Stage-2 的 `ath12k` 会看到一个「已经初始化过、状态未知」的设备。

**可能表现**：`ath12k` probe 超时 / 固件下载失败 / `qmi` 通信超时 → **内核能起、WiFi 完全没有**。这与公开的 ipq53xx 移植经验一致（同平台 GL-BE9300 也是长期卡在 ath12k 负载 hang）。

**核实方法**：Stage-2 启动后 `dmesg | grep -i ath12k`、`ls /sys/bus/pci/devices/`、`lspci -nn` 是否还能看到 QCN9224 的 device id。

**修法方向**（择一，都属 Stage-1 侧动作）：kexec 前 unbind PCIe 设备并触发 PERST；或依赖 Stage-2 DTB 里的 `reset-gpios` 由驱动自己复位；或接受「Stage-2 无 WiFi」，先验证内核能稳定跑起来。

> 这一条与 R1 独立：即使 R1 修好，WiFi 也未必能用。

---

## R4. KPSS WDT 跨 kexec 未交接

**逆向依据**：仓库自己的取证（`docs/TECHNICAL_REVIEW.md` §3.4）已记录 `WDT_EN=0x1`、`BITE=0xea600`（30 s @32 kHz），且新增了「无条件重装 + dry-run MMIO 校验」。

**含义**：30 s 硬件看门狗在 kexec 后**继续计时**。Stage-2 内核要在 30 s 内完成解压、初始化、并用 `qcom,kpss-wdt` 接管喂狗。6.18 的 initramfs 启动 + overlay 挂载 + UCI 初始化很可能超过 30 s。

**可能表现**：整机在 Stage-2 启动中途硬复位 → 日志断在某个位置 → 看起来像「挂死」，实际是 WDT 咬。**这是最容易被误判为「内核挂了」的一条。**

**核实方法**：用 `ramoops` / 飞行黑匣子（`0x57f00000`）看最后一条 trace；如果 trace 停在 Stage-2 早期且无 panic，优先怀疑 WDT 而非内核 bug。也可临时把 Stage-1 的 WDT 关掉跑一次做对照。

**修法方向**：Stage-2 早期（`initramfs` 之前或最早期 init）先把 WDT 重装为长超时或 disable，由 `qcom,kpss-wdt` 驱动正常接管后再交还。

---

## R5. 原厂 `/memreserve` 与低端 reserved 丢失（⚠ 已降级，第二轮 review）

**逆向依据**：原厂 FDT 的 `/memreserve` 只有一项 `0x484ef000 + 0xe000`（28 KB），`/proc/iomem` 也显示 `484ef000-484fcfff : reserved`；另有 `40ac0000-40b4ffff : reserved`（576 KB）。

**含义**：`0x484ef000` 紧贴 `fdt_high=0x48500000`，是 U-Boot 处理 FDT 时的工作区。Stage-2 若不保留它，理论上可能踩到 U-Boot 留下的残留数据。

**风险评估**：实际危害低，第二轮 review 判断可**降级**——`0x484ef000` 是 U-Boot 给原厂内核放 FDT 的工作区、`0x40ac0000` 是原厂内核自己的保留区，Stage-2 加载在 `0x58000000`，都不涉及。保留在表里成本为零，但已不再是必须动作。

---

## R6. Stage-2 依赖 TEE 的驱动

**逆向依据**：`0:QSEE`、`0:DEVCFG` 存在，DEVCFG 内含 `secure_app_load_region_size`、`OEM_pil_security`、`OEM_rollback_ver_upgrade_hlos_ctrl`；熔丝已烧（`qfprom0/authenticate=1`）。

**含义**：Stage-2 里凡是走 `qseecom`、`qcom_rng`、`qcom_scm`、efuse 读取的驱动，都要跟一个「已经被 Stage-1 初始化过、且不认识 Stage-2 内核」的 TEE 打交道。

**可能表现**：`qcom_rng` 初始化失败导致启动早期熵不足（`crng init done` 延迟）、`qseecom` 客户端注册失败、读取 efuse 的驱动报错。

**核实方法**：Stage-2 `dmesg | grep -iE "qseecom|rng|scm|efuse"`。

**备注**：这类失败通常是**降级**而不是致命（缺熵可以靠 `random.trust_cpu` 或硬件 RNG 兜底），但会让启动变慢，进而与 R4 的 30 s 窗口叠加。

---

## R7. clock / power domain 与 GIC 的残留状态

**逆向依据**：原厂内核通过 `smc` 管理电源域，`CONFIG_ARM_PSCI_CPUIDLE is not set` 说明空闲路径不是纯 PSCI；GIC 状态在 kexec 后不会自动复位。

**可能表现**：Stage-2 的 `clk` / `gdsc` / `rpmh` 驱动认为某个时钟已被 enable（引用计数残留），导致 `clk_prepare_enable` 返回成功但硬件并未真正使能；或中断无法触发。

**核实方法**：Stage-2 里检查 `cat /sys/kernel/debug/clk/clk_summary`（需 6.18 打开 debugfs）、以及 `/proc/interrupts` 是否有增长。

**修法方向**：优先靠 Stage-2 DTB 里的 `clocks`/`power-domains` 描述让驱动走完整初始化路径，而不是依赖「上电默认状态」。ARM64 标准 kexec 会在跳转前做 GIC/定时器清理，自定义 trampoline 需要确认是否等价。

---

## 建议的核实顺序（成本从低到高）

1. **静态**：把 Stage-2 DTB 的 `reserved-memory` 与本文 R1 表格逐项比对（纯离线，5 分钟）。
2. **静态**：确认 trampoline 是否处理 secondary cores 与 WDT（读 `kmod/arm64_trampoline.S`，纯离线）。
3. **实机只读**：起一次 Stage-2，只看 `Brought up N CPUs`、`/proc/iomem`、`dmesg | grep ath12k`，不做任何写入。
4. **对照实验**：临时 disable Stage-1 WDT 跑一次，用于区分「WDT 咬」和「内核挂」。
5. 以上都通过后，再谈 WiFi。

---

## 附：实测内存参照

```
MemTotal            883956 kB
原厂 System RAM     40000000-49afffff / 4d300000-4dafffff / 4ec00000-51dfffff
                    55000000-561fffff / 56300000-7f6fffff
/memreserve         484ef000 +0xe000
reserved-memory     14 节点，0x49b00000-0x56300000 连续 174 MB
```

Stage-2 可用安全窗口（扣除上述保留后）与原仓库 `0x56300000-0x7e000000` 判断一致；**问题不在窗口选择，而在 Stage-2 运行期是否把这些区重新声明给内核**。

---

## 附二：R2 / R3 / R4 的代码核对结果

> 核对对象：`kmod/rd08_kexec.c`（792 行）、`kmod/arm64_trampoline.S`（139 行）、`scripts/kexec-safe-boot.sh`。
> 只读审阅，未修改代码。以下结论均为代码事实 + 设备实测，可逐条复现。

### R2 — ⚠ 已撤回（第二轮 review 更正）

第二轮 review 指出该结论不成立：`tools/rd08-kexec-load.c` 的 `ensure_single_cpu0()` 在 `EXEC` 之前就对 `cpu1..7/online` 写 `0` 并回读确认 `online == "0"`（CPU hotplug / PSCI CPU_OFF），模块侧还会检查 `__cpu_online_mask`。secondary cores 已被下线，不是「没停」。

误判原因：我只搜了 `kmod/rd08_kexec.c` 与 `scripts/kexec-safe-boot.sh`，漏了 `tools/rd08-kexec-load.c`。另外 `smp_send_stop()` 是 crash kexec 的路径，副核会在旧内核里关中断空转，而它们所在内存马上要被新内核覆盖——按原建议改反而有害。主线普通 kexec 走的是 `smp_shutdown_nonboot_cpus()`（hotplug），本项目已在用户态做了等价动作。

→ **本条撤回。**

### R3 — 部分覆盖，但设备未复位

`device_shutdown()` 会走到 PCIe / ath12k 的 shutdown 回调（可能把设备置 D3hot），但代码里没有 PERST、没有 `unbind`、没有 `reset-gpio` 操作。

静态无法判定 Stage-2 `ath12k` probe 时会看到什么状态——**这条只能实测**（`lspci -nn` + `dmesg | grep ath12k`）。保留在风险清单里。

### R4 — ⚠ 已更正：时间预算说法收回

原判断「Stage-2 要在 30 s 内完成解压 + initramfs + overlay + uci」说过头了：30 s 的约束只针对 6.18 内核的 `qcom_wdt` 驱动 probe（`QCOM_WDT=y`，发现 WDT 在跑后由内核代喂，上限由 `watchdog.open_timeout` 控制），与用户态启动阶段无关。原修法建议「Stage-2 早期把 WDT disable」不应采用——会去掉回滚兜底。

WDT 本身仍是正确的保护措施：代码在 `device_shutdown()` 之后无条件重新 arm KSPS WDT，超时沿用原厂 30 s。

### 新增 R8 — trampoline 的 cache 顺序可能反向覆盖新内核

`arm64_trampoline.S` 的 copy 完成后（L106–113）对目标区间执行 `dc civac`：

```
.Lflush_dst:
    bic  x12, x12, x24
.Lflush_line:
    dc   civac, x12        ← clean + invalidate
```

`civac` 的 clean 语义是**把本行写回内存**。如果目标区（`0x58000000`，41 MB）存在 Stage-1 遗留的 dirty line，clean 会把**旧数据**写回，正好覆盖刚 copy 进去的新内核。

注意：trampoline 在 copy 前已清 `SCTLR_EL1.C`（L48–55），但**已存在的 dirty line 不会因此消失**，只会在 eviction 时写回——而这里是被显式触发。

**正确顺序**：copy 之前先对目标区间 `dc ivac`（invalidate only，丢弃旧数据），copy 之后再 `dc civac`。ARM64 主线 kexec 的 `__flush_dcache_area()` 之所以在 copy 前后都调用，就是这个原因。

**概率**：取决于 Stage-1 是否在 `0x58000000` 一带留下 dirty line。该区在原厂 `System RAM` 内，被页缓存/网络栈用过的可能性不低。建议即使先修 R2，也一并调整这里。

### 附带观察：MAIR_EL1 依赖原厂值

`handle_exec()` 改 `TTCR_EL1` 时未备份/重设 `MAIR_EL1`。原厂值 `0xbbff440c0400`，其中 attr0 = `0x00`（Device-nGnRnE）。若 idmap 页表的 `AttrIndx` 指向 attr0，Normal 内存会走 Device 语义——能跑但极慢，且可能影响 trampoline 期间的访存合并。`docs/TECHNICAL_REVIEW.md` §3.2 已自行标注此疑点，此处仅确认它确实没被处理。

