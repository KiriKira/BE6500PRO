# RD08 kexec 方案 Review 结论与修复记录

> 本文是对"原厂签名 5.4.213 → ImmortalWrt 6.18 内存热引导"整套方案的独立 review 结论，以及据此落地的修复。
> 证据（原厂 U-Boot 逆向、FDT reserved-memory 等客观事实）见 [UBOOT_REVERSE_ENGINEERING.md](UBOOT_REVERSE_ENGINEERING.md)。
> 本文的风险判断与修复是 reviewer 的推论，不是原厂事实。

---

## 0. 与 PR #1 的关系

PR #1 提供了一次独立逆向取证。按"只采纳证据、不采纳推论"的原则处理：

- **已采纳（证据）**：原厂 U-Boot 分区/命令表/`do_bootmiwifi` 控制流/内核镜像结构/secure boot 熔丝状态，以及原厂 FDT 的 14 项 `reserved-memory`、`/memreserve`、`/proc/iomem`、`psci method=smc`。全部并入 `UBOOT_REVERSE_ENGINEERING.md`。
- **未采纳（推论）**：PR #1 的 `KEXEC_RISK_FROM_REVERSE_ENGINEERING.md` 整篇风险推导，以及 U-Boot 文档原 §7「对本仓库路线的含义」。风险判断改以本文为准（结论有重合，但依据与编号独立）。

---

## 1. Wi-Fi 可行性（第一优先级，go/no-go）

**结论：GO —— 无硬堵。** hermes 已按请求从原厂只读取证全部 5 项（见 PR #1 新增的 `WIFI_BRINGUP_EVIDENCE.md`），逐条核对后设备专属参数全部与本仓库一致。

### 1.1 原厂取证核对结果

| 项 | 原厂事实 | 对本仓库的影响 |
| --- | --- | --- |
| QCN9224 数量/接口 | **只有一块**，接 `pcie1@18000000`（domain1），PERST=**GPIO47** active-low；pcie0/pcie2 均 disabled；无 `wake-gpios`；`/sys/class/remoteproc` 只有一个 `QCN9224_PCI1` 实例 | 与 6.18 `ipq5332-common-wifi.dtsi`（`&pcie1` okay、`perst-gpios=<&tlmm 47 GPIO_ACTIVE_LOW>`）逐字匹配，**不需要补 pcie0/wifi2** |
| 内置射频 board-id | `qcom,board_id = 0x12`（固件 `bdwlan.b12`） | 仓库 DTS `wifi0 board-id=18` **已确认正确** |
| QCN9224 board-id | `0x2`（固件 `qcn9224/bdwlan.b0002`，**无 b15**） | 仓库 DTS `wifi1 board-id=2` **已确认正确；切勿改成 21**（21=0x15 是 gl-be6500 自己的 BDF，也是原厂那块 disabled 的 pcie0 候选描述） |
| ART 校准偏移 | 内置 `0x1000/0x20000`、QCN `0x26800/0x2d000`（运行时 caldata 大小 0x20000 / 0x2d000，与非 Pro 一致） | `12-ath12k-caldata` 经 apply 脚本挂到 `xiaomi,be6500` 分支即得到这组偏移，正确 |
| 固件 | 原厂为 QSDK `5332.wlanfw.eval`（`/lib/firmware/IPQ5332/WIFI_FW/…`，`fw_version 0x1106ffff`），**无** `/lib/firmware/ath12k/` | 见 1.2 |
| remoteproc | `d100000.remoteproc`(Q6)、`4ab000.remoteproc_pd1`(WCSS PD)、`QCN9224_PCI1` 三个均 running | quiesce 的 `echo stop` 路径有效 |

### 1.2 固件 ABI（原 5 项里唯一曾无结论的一项）—— 已收口

6.18 的 `qualcommbe/ipq53xx` 目标**默认自带 ath12k 固件**（`target.mk`: `ath12k-firmware-ipq5332-ddwrt` + `ath12k-firmware-qcn9274-ddwrt`，装到 `ath12k/IPQ5332/hw1.0/`、`ath12k/QCN9274/hw2.0/`）。内置 Q6 走 `firmware-name = "ath12k/IPQ5332/hw1.0/q6_fw0.mdt"` 经 TZ PAS 加载。**因此根本不加载原厂 eval 固件**，"eval↔ath12k ABI" 这个担忧不成立。同 SoC（ipq5322）的 `glinet_gl-be6500` 用的就是这套 ddwrt 固件并已在该树上作为正式设备工作 → 同一 IPQ5332 TZ 能通过其 PAS 认证。

> 更正：树里 `xiaomi_be6500`（非 Pro）SOC 是 **ipq5312**，不是 ipq5322，不能作对标；真正同 SoC 的参考设备只有 **glinet_gl-be6500（ipq5322）**，dtsi/固件包/拓扑一致。

### 1.3 go/no-go 判定与剩余项

判定 **GO**：设备专属参数（单卡 / pcie1 / PERST47、内置 board-id 18、QCN board-id 2、caldata 偏移）全部与原厂一致，固件由 6.18 自带且有同 SoC 已支持设备背书。

剩余项（均非"永远点不亮"）：
- **（上机验证）** Q6/WCSS 在 kexec 后的 PAS 重新认证 —— 缓解：quiesce 先 `echo stop` 让三个 remoteproc 干净下线。
- **（上机验证）** QCN9224 / PCIe RC 在 stage-2 的重新 probe（PERST GPIO47）—— 缓解：quiesce 先 `remove` 端点，6.18 qcom-pcie 驱动 probe 时重跑控制器初始化并拉 PERST。
- **（编译期，已请 hermes 拉二进制 blob）** 权威板数据：`bdwlan.b12`（内置 0x12，63,488 B）与 `qcn9224/bdwlan.b0002`（QCN 0x2，100,352 B）。用于生成 RD08 自己的 `ipq-wifi-xiaomi_be6500-pro`，而不是拷 gl-be6500（QCN board-id 21）或非 Pro（ipq5312）的板数据。拿到前，`apply-rd08-port.sh` 回退到 gl-be6500 板数据（内置 board-id 18 恰好相同）并对 QCN 的 board-id 差异告警；drop-in 位置见 `openwrt/wifi-board/README.md`。

---

## 2. P0（上机前必须修）—— 已落地

### P0-1 trampoline 缓存顺序（对应 PR 的 R8 / 旧 review R1）
`kmod/arm64_trampoline.S`：原来只在**拷贝之后**对目标区做 `dc civac`。若 L1/L2 残留指向 `0x58000000+` 的脏行，`civac` 会把旧数据写回、覆盖刚拷入的新内核。
修复：拷贝**之前**先 `dc ivac` 作废目标区（即使被 hypervisor 升级成 civac 也安全，因为 clean 发生在拷贝前）；拷贝之后改为 `dc ivac`（只作废、绝不回写），杜绝任何把脏数据写回覆盖新内核的路径。trace 页仍用 `civac`（需要 clean 到 DRAM 以跨复位保留）。反汇编已确认：pre-copy ivac → copy → post-copy ivac。

### P0-2 硬件 WDT 回滚兜底
`kmod/rd08_kexec.c`：
- WDT 现在对**任何真实 EXEC 强制武装**（不再看 `PING_WDT` 标志），武装失败直接中止，避免"忘了带标志就无兜底地跳"。
- `scripts/kexec-safe-boot.sh`：`quiesce` 前经 `setsid` 启动独立 **userspace dead-man**（`sleep N; sysrq b; reboot -f`）。它覆盖最棘手的一类挂死——某驱动 `.shutdown` 睡死、调度器仍在跑、原厂内核的 watchdog worker 继续喂狗导致 HW WDT 永不咬——此时 dead-man 进程仍会被调度并强制复位回原厂。
- 信号 trap 从仅 `EXIT` 扩到 `EXIT HUP INT TERM PIPE`。

### P0-3 stage-2 reserved-memory 缺失
`openwrt/dts/ipq5322-xiaomi-be6500-pro.dts`：主线 6.18 SoC dtsi 已保留 `0x49b00000-0x4d900000`（tzapp/bootloader/sbl/tz/smem/q6），但 stock 的 MLO 池与两块 QCN9224 carveout（`0x4db00000-0x55000000`）、`dma_pool1`（`0x7f700000+`）在 6.18 仍是普通 RAM。已补 `no-map`：
- `rsvd_mlo_qcn9224@4db00000`（0x7500000）
- `rsvd_dma_pool1@7f700000`（0x900000）
- `kexec_trace_low@57f00000`（飞行黑匣子页，防 6.18 启动后崩溃前覆写）

并新增**自动化比对**：`tools/fdt_patch.c` 增 `fdt_collect_reserved()`（解析 `/memreserve` + `/reserved-memory`），`rd08-kexec-load` 增 `--check-reserved` 模式与 `--exec` 内置校验，对照一张原厂 no-map 必保表（`g_required_reserved[]`，源自原厂 FDT 证据）。`kexec-safe-boot.sh` 预检会调用它；任一区未保护即拒绝引导。测试见 `tests/test_reserved_check.py`。

### P0-4 DMA 静默（对应 PR 的 R3）
- `kmod/rd08_kexec.c`：`device_shutdown()` 前把 `kexec_in_progress`（kallsyms 解析）置 1，使原厂 `pci_device_shutdown()` 清各 PCIe 端点的 Bus Master（否则 QCN9274/9224 的 DMA 不会被清）。
- `device_shutdown` 符号缺失且未显式 `--skip-dev-shutdown` 时**拒绝引导**（原来静默跳过）。
- `scripts/kexec-safe-boot.sh`：`quiesce` 增加 remoteproc stop、PCIe wifi 端点 remove、`lsmod`/`rmmod`/`lspci` 结果写入 `last_boot.log`（原来全部 `2>/dev/null` 吞掉）。

### P0-5 可诊断性
- 飞行黑匣子页 `0x57f00000` 现已在 6.18 DTS 标记 `no-map`，使 6.18 启动后崩溃也不会覆写它。
- （权衡）未新增 WDT 自检 ioctl：要让它真实验证"bite 能复位回原厂"，必须与真实 kexec 一样离线全部副核并关中断，否则原厂 watchdog worker 仍会喂狗，复杂度近乎一次 mini-kexec。改为依赖"强制 WDT + dead-man + 金丝雀首跳"，并建议首次真机先只读验证黑匣子跨复位（见 §4）。

### P0-6 ramoops 压缩记录
`scripts/kexec-safe-boot.sh` 与 loader 默认 cmdline 加 `pstore.compress=none`，使 6.18 的 oops/panic 记录保持明文、`ramoops-dump` 可直接读（避免给静态 musl 工具引入 zlib 依赖）。

### P0-7 cmdline 兜底参数
加 `panic=5 oops=panic pstore.compress=none watchdog.open_timeout=120`。其中 `watchdog.open_timeout` 关键：6.18 发现 HW WDT 在跑后，没有用户态持有者时内核会一直代喂；绑定 120s 让 preinit/procd 卡死也能回滚而非永久挂起。

---

## 3. P1 —— 已落地

- `alloc_safe_page`：被拒页改为挂**持久拒绝列表**（RESET 时统一释放），消除原来每次成功就归还、下次又拿回同一坏页的 O(n²) 与伪 ENOMEM。
- 要求 `SET_BOOT` 先于 `ADD_SEGMENT`（否则第一个 segment 会错误地把 `min_dst_pa` 锚到自身）。
- `SET_SYMS` 不再用 0 覆盖内核态已解析的符号。
- `/dev/rd08_kexec` 独占打开（手写 LL/SC 原子，避免引入 `__aarch64_swp4_sync` 等外部符号）。
- EXEC 入口自检：MPIDR==0、`__cpu_online_mask` 仅 CPU0 在线、`MAIR_EL1` AttrIndx4==0xff（idmap 用）。
- `host/rd08-bringup.py`：boot-once 超时 150s→300s；`tarfile.extractall` 改为 `safe_extractall`（3.12 用 `filter="data"`，旧版手工防目录穿越/软链逃逸）。
- overlay preinit：按**卷名 `data`** 查找 UBI 卷（不再盲取 `_0`，避免误挂原厂加密容器卷），找不到才回退 `_0`。
- healthcheck：isolated 模式下 `/mnt/other_vol` 未挂载即判为失败并回滚（原来静默停在半残 6.18）。
- `ifdown wan`（发 PPPoE PADT）、跳转前 `sync`。

---

## 4. 建议的上机顺序（成本从低到高）

1. 修完后先跑 `make test`（已全绿）与真机 `kmod-dry-run`（校验 WDT MMIO 映射与黑匣子线性映射）。
2. 真机只读验证：`boot-once` 前先确认黑匣子能跨一次普通热重启保留（排除 `0x57f00000`/ramoops 被原厂启动覆写的疑虑）。
3. **金丝雀首跳**：首个 6.18 镜像不带 ath12k/PPE，preinit 写标记即 `reboot`，先验证 kexec 路径 + WDT 回滚本身。
4. 金丝雀通过后，再带 Wi-Fi，`boot-once --timeout 300`，用 `dump-log` 看黑匣子 + ramoops + preinit/diag。

---

## 5. 已知限制 / 后续项

- Wi-Fi 的 5 项原厂参数确认（见 §1）未完成，已 `@hermes` 请求；**这是 go/no-go 的决定因素**。
- WDT 自检 ioctl、`ramoops-dump` 的 zlib 解压、host SSH host-key 固定（防 MITM）、CI pin ImmortalWrt commit 与工具链 SHA256 —— 均为后续项，本轮未做。
- 飞行黑匣子写的是 `0x57f00000` 这块原厂运行时的活页；跳转前写它属于拆除前动作，低风险，但"更干净"的做法是改为分配页 + `/memreserve`，列为后续改进。

---

## 6. R1–R7（原 `TECHNICAL_REVIEW.md` 清单）答复

| 项 | 结论 |
|---|---|
| R1 | trampoline 缓存顺序**确为 bug**，已修（§P0-1） |
| R2 | idmap 用 AttrIndx4（MAIR 0xff，Normal WB），切换序列正确；另加运行时 MAIR 断言 |
| R3 | 原区分不了"卡在 device_shutdown"与"被 R1 踩坏"；修完 P0-1/2 后可区分。不建议把 `--skip-dev-shutdown` 当常规路径 |
| R4 | 30s 够用（6.18 `QCOM_WDT=y` 自动接管喂狗）；真正风险是喂狗方永不停，已用 `watchdog.open_timeout` + dead-man 兜底 |
| R5 | reserved-memory **确有缺失**，已补 no-map + `--check-reserved` 自动比对（§P0-3） |
| R6 | UBIFS 跨版本风险低（格式版本 5、沿用 superblock 压缩器、断电容忍）；跳转前 `sync`，不强制 remount-ro（黑匣子日志需保持可写） |
| R7 | `SW_TTBR0_PAN` 包装器无竞态，与上游一致 |
