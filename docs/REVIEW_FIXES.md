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

**结论：GO —— 无硬堵。** hermes 已按请求从原厂只读取证全部 5 项（原始取证见 PR #1 的 `docs/WIFI_BRINGUP_EVIDENCE.md`，该文件随 PR #1 合入、不在本 PR 内；下表已摘录全部结论），逐条核对后设备专属参数全部与本仓库一致。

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
- **（编译期，已闭环）** 权威板数据：hermes 已从原厂只读取出 `bdwlan.b12`（内置 0x12，63,488 B）与 `qcn9224/bdwlan.b0002`（QCN 0x2，100,352 B），经 sha256 字节级核对后入库为 `openwrt/wifi-board/board-xiaomi_be6500-pro.{ipq5332,qcn9274}`（校验和/来源见 `README.blobs.md`）。注意它们是**原始 bdwlan BDF，不是 board-2.bin**：`apply-rd08-port.sh` 用 `openwrt/scripts/ath12k-board2.py` 把它们封装成 ath12k 的 board-2.bin（条目名 `bus=ahb,qmi-chip-id=0,qmi-board-id=18` / `bus=pci,qmi-chip-id=0,qmi-board-id=2`），并另装原始 BDF 为 `board.bin` 兜底（见 §7.2）；gl-be6500（QCN board-id 21）仅作缺档时的安全网回退并告警。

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
- `kmod/rd08_kexec.c`：`device_shutdown()` 前把 `kexec_in_progress`（kallsyms 解析；5.4 里是 1 字节 `bool`，只写 1 字节，见 §7.1）置 1，使原厂 `pci_device_shutdown()` 清各 PCIe 端点的 Bus Master（否则 QCN9274/9224 的 DMA 不会被清）。
- `device_shutdown` 符号缺失且未显式 `--skip-dev-shutdown` 时**拒绝引导**（原来静默跳过）。
- `scripts/kexec-safe-boot.sh`：`quiesce` 增加 remoteproc stop、PCIe wifi 端点 remove、`lsmod`/`rmmod`/`lspci` 结果写入 `last_boot.log`（原来全部 `2>/dev/null` 吞掉）。

### P0-5 可诊断性
- 飞行黑匣子页 `0x57f00000` 现已在 6.18 DTS 标记 `no-map`，使 6.18 启动后崩溃也不会覆写它。
- WDT 咬复位自检（第二轮补上，见 §7.3）：`kexec-safe-boot.sh wdt-canary` 离线副核、关中断、按 EXEC 同样的方式武装 KPSS WDT 后自旋，验证"bite 能复位回原厂、而不是落进高通 download 模式"，并顺带验证 `0x57f00000` 能否跨复位保留。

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

1. 修完后先跑 `make test`（已全绿）与真机 `kmod-dry-run`（校验 WDT MMIO 映射与黑匣子线性映射；看 dmesg 里 `kexec_in_progress` / `__cpu_online_mask` 是否解析到）。
2. **WDT 咬复位自检**：`host/rd08-bringup.py wdt-canary`（或真机 `kexec-safe-boot.sh wdt-canary 10`，回原厂后 `wdt-canary-result`）。**不通过就不要 boot-once**：说明一旦 6.18 挂死，WDT 救不回来。
3. 真机只读验证：`boot-once` 前先确认黑匣子能跨一次普通热重启保留（排除 `0x57f00000`/ramoops 被原厂启动覆写的疑虑）。
4. **金丝雀首跳**：首个 6.18 镜像不带 ath12k/PPE，preinit 写标记即 `reboot`，先验证 kexec 路径 + WDT 回滚本身。
5. 金丝雀通过后，再带 Wi-Fi，`boot-once --timeout 300`，用 `dump-log` 看黑匣子 + ramoops + preinit/diag。

---

## 5. 已知限制 / 后续项

- Wi-Fi 的 5 项原厂参数已全部取证核对（§1，结论 GO）；剩余只有上机项（PAS 重新认证、PCIe 重新 probe、ath12k 实际选中哪个板数据条目）。
- `ramoops-dump` 的 zlib 解压、host SSH host-key 固定（防 MITM）、CI pin ImmortalWrt commit 与工具链 SHA256 —— 均为后续项，本轮未做。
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

---

## 7. 第二轮 review 的 P0 修复

第二轮 review 在本 PR 上发现 4 个上机前必须处理的问题，修复如下。

### 7.1 `kexec_in_progress` 写宽度
5.4 的声明是 `extern bool kexec_in_progress;`（1 字节），原代码按 `int` 写了 4 字节（反汇编 `str w1,[x0]`），会踩到链接器放在它后面的 3 个字节，而且发生在 `device_shutdown()` 之前。改为 `volatile uint8_t` 单字节写（反汇编已确认为 `strb w1,[x0]`）。
另外 `kexec_in_progress` / `__cpu_online_mask` 是数据符号，只有原厂开了 `CONFIG_KALLSYMS_ALL`（前者还要 `CONFIG_KEXEC_CORE`）才查得到；查不到时对应步骤会被静默跳过。现在模块加载时与 `kmod-dry-run` 都会把解析结果打到 dmesg（`kmod-dry-run` 会显示），查不到时给出 WARNING。

### 7.2 Wi-Fi 板数据格式
入库的两个 blob 是原始 bdwlan BDF（开头 `01 00 78 03…` / `01 00 04 04…`，没有 `QCA-ATH12K-BOARD` 魔数）。ipq-wifi 把 src 文件装成 ath12k 的 `board-2.bin`，ath12k 会以 "invalid board magic" 拒绝，Wi-Fi 起不来，比回退到 gl-be6500 还差。
- 新增 `openwrt/scripts/ath12k-board2.py`（仅用标准库）：按 ath12k `board-2.bin` 容器格式（与 ath12k-bdencoder 相同）封装原始 BDF。它的 `lookup` 逐行复刻驱动的查找循环（含长度校验），所以 lookup 通过就是驱动能查到。
- `apply-rd08-port.sh`：把原始 BDF 封装成 board-2.bin，条目名就是 ath12k 构造的名字（`bus=ahb,qmi-chip-id=0,qmi-board-id=18`、`bus=pci,qmi-chip-id=0,qmi-board-id=2`；chip_id 0 来自原厂 cnss 日志，可用 `RD08_WIFI_CHIP_ID` 覆盖），封装后立即用 lookup 自检。另把原始 BDF 装成 `board.bin`：board-2.bin 没有匹配条目时 ath12k 会退回读它（board API 1）。构建日志会列出 gl-be6500 容器的条目名用于交叉核对，chip-id 格式不一致时告警。
- 测试：`tests/test_wifi_board_data.py` 校验 blob 的 sha256、容器格式、错名拒绝，并对一棵假的 immortalwrt 树真跑 `apply-rd08-port.sh`，检查装出来的文件驱动能读。

### 7.3 WDT 咬复位自检（download 模式风险）
kexec 不走 reboot notifier。如果 WDT 咬复位时高通 download（crashdump）cookie 还在，板子会停在 download 模式，而不是回到原厂。这可能就是 Trial #2 一直挂着的原因，目前**未验证**。新增可重复的真机自检：
- 模块新增 `RD08_KEXEC_IOC_WDT_CANARY`：在 `0x57f00000` 写入带时间戳的金丝雀页 → 关中断 → 按 EXEC 同样的参数武装 KPSS WDT（BARK = bite − 1 s）→ 自旋。超过 bite + 10 s 还没复位，就恢复 WDT 寄存器和借用的 RAM 字节，返回 `-ETIMEDOUT`，不留后遗症。
- loader 新增 `--wdt-canary <5..30>`：离线 CPU1–7（否则 procd 会在副核上继续喂狗），然后调用 ioctl；没复位时把副核重新上线。
- `kexec-safe-boot.sh wdt-canary [sec]` / `wdt-canary-result`：用 `boot_id` 判断是否真的发生了复位，并检查 `0x57f00000` 是否跨复位保留；auto-boot 开启时拒绝执行；`status` 会显示自检状态。
- `host/rd08-bringup.py wdt-canary`：一键执行，用 `boot_id`（而不是 `uname -r`）判断是否重启；超时未回来就提示多半卡在 download 模式、需要断电重启。
- 为免"没咬 → 关中断太久 → 原厂 lockup 检测 panic 重启"被误判为 PASS，自检前会关掉 `softlockup_panic`/`hung_task_panic`/`panic_on_rcu_stall`；重启后找不到带本次时间戳的金丝雀页时只报 `PASS (unconfirmed)`。
- 判读：PASS 说明在不经过 `device_shutdown` 的条件下 bite 能回原厂（`device_shutdown` 只可能清掉 download cookie、不会设置它，所以 kexec 路径不会更差）。FAIL 则在修好之前不要 boot-once。

### 7.4 reserved-memory 校验
- `verify_stage2_reserved()` 先合并相互重叠或首尾相接的保留区，再判断覆盖。原来要求单个节点完整覆盖，dtsi 把 q6 拆成相邻的几个节点时会误报。
- `fdt_collect_reserved()` 与内核一样忽略 `status` 不是 `okay`/`ok` 的子节点（原厂 FDT 里就有 disabled 的保留节点），只认深度为 2 的 `/reserved-memory`。
- CI 新增门禁 `tests/check_stage2_dtb.py`：对**实际构建出的** DTB 跑 `--check-reserved`。tzapp…q6 这几段由 immortalwrt 树的 SoC dtsi 提供，只有这样才能验证。不通过就不产出 bundle；如果失败，在本仓库 DTS 里按失败信息补显式节点。

## 8. 第二轮 review 的 Medium 修复

### 8.1 `seed-stock-config.sh` 遇缺项整体中止
原脚本 `set -e`，每个提取函数在缺项时 `return 1`：只开一个频段、WAN 不是 PPPoE、root 没设口令，任何一项都会让脚本在第一处缺项直接退出，后面的项和 overlay 脚本都不装。现在每项失败只记为跳过，最后打印 `Seed completed with skipped item(s): …`，退出码仍为 0。
测试 `tests/test_seed_config.py`：用桩 `uci` 跑完整配置和"只有 5G + DHCP WAN + root 锁定"两种情况；在原脚本上会失败。

### 8.2 宿主机工具不校验 SSH 主机密钥
纯 Python SSH 客户端原来不验证服务器签名，也不记录主机密钥，同网段任何人都能冒充路由器拿到口令。
- 现在按服务器 KEXINIT 协商 kex / 主机密钥 / 加密算法，验证交换哈希上的主机签名（`ssh-ed25519`、`rsa-sha2-256`、`ssh-rsa`），签名错误或算法不一致直接断开，**在发送口令之前**完成。
- 主机密钥按 TOFU 记录在 `~/.config/rd08-bringup/known_hosts`（或 `$RD08_KNOWN_HOSTS` / `--known-hosts`）。同一 IP 允许记录多把密钥：原厂和 6.18 的 dropbear 密钥不同。地址已知但出现新密钥时拒绝连接，并提示先在串口/控制台核对指纹。
- `--accept-new-host-key`：接受并记下新密钥，用于**第一次登录 6.18**。`--host-key SHA256:…`（可重复）钉死指纹，优先于记录文件。
- `--use-system-ssh` 时使用 `StrictHostKeyChecking=accept-new` 和单独的 `<store>.openssh` 文件。

### 8.3 `fetch` 与 `boot-once` 判定
- `fetch` 原来取的是仓库里任意分支、任意工作流最近一次成功的运行，并且会清空整个 `--out` 目录。现在只取 `--workflow`（默认 `build-rd08-6.18.yml`）在 `--branch`（默认 `main`）上最近一次**成功**的运行，并且只替换 `openwrt-boot/` 和 bundle 压缩包。
- `boot-once` 用 `boot_id` 判断是否真的重启了。原来固定等 12 s 后只看 `uname -r`：只要 SSH 还能连上原厂（脚本还在 quiesce，或在跳转前就失败退出），就会立即误报"回退到 5.4"并去拉排障日志。现在 `boot_id` 没变就继续等；后台命令把退出码写进 `/tmp/rd08-boot-once.log`，`boot_id` 没变且已有退出码时报告"跳转前已停止"并返回 1。`boot_id` 变了才按 `uname -r` 判断是 6.18 还是回退。主机密钥校验失败返回 3。

### 8.4 safe-boot 日志时间与 quiesce 顺序
- 日志每行带 `/proc/uptime`（`[rd08-kexec +123.45s]`）。quiesce 结束和 EXEC 之前各记录一次已用掉的 dead-man 预算，剩余不足 15 s 时告警。回退后从 `last_boot.log` 就能看出时间花在哪里。
- quiesce 顺序改为：先卸载 Wi-Fi 主机驱动（`ecm_wifi_plugin … ipq_cnss2`，由驱动自己的 remove 路径正常关闭固件）→ 移除 PCIe 无线端点 → 按 user PD（`4ab000.remoteproc_pd1`）→ PCIe（`QCN9224_PCI1`）→ 根 Q6（`d100000.remoteproc`）的顺序停 remoteproc → 最后卸 NSS/PPE。原来是先停所有 remoteproc 再卸驱动：驱动还绑着的时候 Q6 被停掉，驱动会把它当成固件崩溃（SSR / ramdump，甚至 panic）。每个 `rmmod` 的成败都写进日志。

### 8.5 模块加固
- `ADD_SEGMENT` 要求 `dst_pa` 8 字节对齐。trampoline 在 MMU 关闭（Device 内存语义）下按 8 字节拷贝，不对齐的 64 位访问会触发对齐异常，而那时没有异常向量。loader 也会对 initrd 地址做同样的检查（DTB 原来就有）。
- `ADD_SEGMENT` 中途失败（已追加了部分拷贝表项）会把状态标记为 poisoned：此后 `ADD_SEGMENT` / `SET_BOOT` / `EXEC` 都会被拒绝，直到 `RESET`。原来这些表项没有任何 segment 记录覆盖，重叠检查也查不到它们。
- 已有 segment 时拒绝 `SET_BOOT`（`-EBUSY`）：已分配的源页只避开了旧的启动窗口，新窗口可能覆盖它们，trampoline 就会在读源页之前把它们覆盖掉。
- EXEC 重新武装 WDT 前校验原厂 bark/bite：bite 不在 10–32 s 内就改用 `wdt_timeout_sec`；bark ≥ bite 时改为 bite − 1 s。
- 测试 `tests/test_kmod_state.py`：把 `rd08_kexec.c` 原样编译成静态 aarch64 用户态程序（`tests/kmod_harness/` 提供假的 ABI 头），在 qemu-aarch64 下运行。覆盖上述各项、拷贝表与 payload 逐块一致，以及 RESET / 卸载后无内存泄漏。CI 安装 `qemu-user` 并强制运行；本地没有 qemu 时跳过，只做静态检查。

---

## 9. 第三轮 Review 修复（PR #1 补充取证 + P0/P1/P2 全量收口）

基于 [REVIEW2_FOLLOWUP_EVIDENCE.md](REVIEW2_FOLLOWUP_EVIDENCE.md) 实机只读取证及独立静态审阅，本轮补修以下问题：

1. **trampoline 全量 Set/Way 缓存清理（P0）**：实测 6.18 `Image` 文件长 `41,117,704 B`，头声明 `image_size = 41,484,288 B`，尾部有 **358 KiB** `.bss`/`init_pg_dir` 未被 copy 表覆盖。`arm64_trampoline.S` 在关 `SCTLR_EL1.M|C|I` 后、拷贝前增加标准 ARMv8 Set/Way 全量 L1D+L2 `dc cisw`，消除 `.bss`/`init_pg_dir` 与整机其余 RAM 的 Stage-1 脏行回写风险。
2. **飞行黑匣子改用模块自有分配页（P1）**：`rd08_kexec.ko` 新增 `RD08_KEXEC_IOC_ALLOC_TRACE`，在 `SET_BOOT` 与 `WDT_CANARY` 中统一通过 `alloc_safe_page()` 分配自有 4 KiB 页（经 `STATUS.trace_pa` 返回），`rd08-kexec-load` 将其注入 Stage-2 `/memreserve/` 并持久化 PA 到 `$STATE_DIR/last_trace_pa` / `wdt_canary.meta`；彻底取消对未取得所有权的固定地址 `0x57f00000` 的写入。
3. **修复 `kmod-dry-run` 副核误拒与 `__cpu_online_mask` 解析（P1）**：原厂 `CONFIG_KALLSYMS_ALL=n`，`__cpu_online_mask` 改为直接绑定 `EXPORT_SYMBOL(__cpu_online_mask)`（内核 `__ksymtab` 解析），并将副核在线 `-EBUSY` 硬门禁限定在非 `DRY_RUN` 的真实 `EXEC` 与 `WDT_CANARY`（并补齐 `handle_wdt_canary()` 的 `MPIDR == 0` 校验）。
4. **收紧 `wdt-canary` 判定（P1）**：`handle_wdt_canary()` 仅在 `msr daifset, #0xf` 且 KPSS WDT 确认武装成功之后才向自有页写入 `WDT_CANARY` + `stamp`；`wdt-canary-result` 将重启、RAM 保留与复位源判定拆开，自有页未保留时一律返回 `INCONCLUSIVE`（退出码 `2`），不再把人工断电误判为 `PASS`；失败返回时恢复 `panic_on_rcu_stall` 并卸载模块。
5. **修复 `/etc` overlay 健康检查门禁（P1）**：`openwrt/files/etc/init.d/rd08-healthcheck` 不再只检 `/mnt/other_vol`，而是通过 `/proc/mounts` 校验 `/etc` 实际以 `overlay` + `upperdir=/mnt/other_vol/openwrt/upper/etc` 挂载；空间不足或 overlay 失败退回 RAM `/etc` 时强制回滚且绝不清除 `kexec_trial`。
6. **修正 `quiesce_stock_services()` 真实 `lsmod` 拓扑与 `deadman` 顺序（P1）**：按实机 `lsmod` 补齐 `monitor`/`smart_antenna`/`telemetry_agent`/`qca_mcs` 并将 `ath_pktlog`、`qca_nss_ppe_tun`/`vlan`/`vp`/`dp`/`ppe` 调整为严格叶节点优先拓扑序；PCIe 枚举改读 `/sys/bus/pci/devices/*`（原厂无 `lspci`）并先 `unbind` `cnss_pci` 再 `remove`；`start_deadman()` 改为先 `sync; reboot -f` 再 `sysrq b`。
7. **宿主机 `rd08-bringup.py` 与 bundle 收口（P1/P2）**：`boot-once`/`wdt-canary` 轮询循环补齐 `run_remote()` 网络异常捕获；`boot-once` 严格匹配 `6.18` 并将 `verify-618` 改为真实功能验收门禁（BTF/nftables/overlay）；`--use-system-ssh` 显式拒绝不支持的 `--host-key`/`--accept-new-host-key` 组合；bundle 与 staging 清单纳入 `seed-stock-config.sh`（共 8 文件）。
8. **`reserved-memory` 严格校验 `no-map` 与准确必保表（P2）**：`fdt_collect_reserved_ex()` 采集 `no-map`/`reusable` 属性并拒绝缺少 `no-map` 或带 `reusable` 的节点；移除 disabled `qcn9224_pcie0`（原表 82 MiB 笔误）与动态 `dma_pool1@1` 固定地址假设，DTS 精确保留 `mlo_global_mem_0@4db00000` + `qcn9224_pcie1@51e00000` + `rsvd_vendor@56200000` + `ramoops@7e000000`。
9. **Wi-Fi `board-2.bin` 补齐 `BD_IE_REGDB` 支持（P2）**：`ath12k-board2.py` 新增 `--regdb` / `lookup-regdb` / `extract-regdb`，`apply-rd08-port.sh` 优先封装 `openwrt/wifi-board/regdb-xiaomi_be6500-pro.bin`，缺省时自动从上游 `board-xiaomi_be6500.*` 提取 `BD_IE_REGDB` 封装进 `board-2.bin`。
10. **杂项修复**：修正 `stage_segment()` 首个段起点高于 `boot.range_start` 时覆写 `min_dst_pa` 的 Bug；`RD08_WDT_TICKS_PER_SEC` 对齐实机 `sleep_clk = 32000 Hz`；移除已被取代的 `docs/KEXEC_RISK_FROM_REVERSE_ENGINEERING.md` 并修正 `UBOOT_REVERSE_ENGINEERING.md` 三处事实笔误。

## 10. PR #3 review 后续修复

针对 PR #3 的 review 结论补修如下。本节修订 §9 第 2、4、6 条的部分做法。

1. **CI 阻塞：kmod harness（Blocker）**：PR #2 引入的 harness `MAIR_EL1` mock 常量写错（Attr4 不是 `0xff`），dry-run 在 4 核在线时被误判失败。现改为 Linux 5.4 实际值 `0x0000bbff440c0400`。dry-run 路径因此不再是死代码，链接需要 `rd08_arm64_trampoline_start/end`。harness 用同一个 asm 块定义这两个符号：分属两个对象时 `end - start` 是 UB，`tramp_size` 校验会失败。
2. **黑匣子改为双写：自有页 + 固定低地址页（P1，修订 §9.2）**：只用自有页时，WDT 回滚后的原厂启动很可能覆写这个任意 PA 的页（原厂 5.4 自顶向下分配，曾实测 `0x7e100000` 被 `STACK_END_MAGIC` 覆盖）。这样 `dump-log` 读不到记录，`wdt-canary-result` 也大多只能给出 INCONCLUSIVE。§5 当初建议「分配页 + /memreserve」，但 `/memreserve/` 只在 6.18 里生效，挡不住原厂重启，这个建议本身不完整。现在的做法：
   * `EXEC` 在 `device_shutdown()` + `syscore_shutdown()` 之后、IRQ 已屏蔽且只剩一个在线 CPU 时，把记录复制到 `0x57f00000`，之后的阶段和 trampoline 都写这一页；自有页继续记录到 `BRANCH_TRAMP`。写之前用 `AT S1E1R` 确认线性映射，并确认该页不含模块自己的代码、`g_kexec` 或当前栈；任一条件不满足就只写自有页。dry-run 打印 `fixed_trace_pa=... usable=0/1`。
   * EXEC 记录的 `canary_ts` 改作 session id，取值为自有页 PA，与 loader 写的 `last_trace_pa` 相同。`ramoops-dump` 打印 `session`；`dump-log` 先读固定页，并判断记录属于本次尝试还是旧记录（STALE），然后读自有页，最后读 legacy 页。
   * `WDT_CANARY` 在武装 WDT 后同时盖章自有页和固定页；固定页的原内容先保存，未发生 bite 时写回。`wdt-canary-result` 两页都读：任一页的 stamp 匹配即 PASS，并给出 `fixed=yes/no owned=yes/no`；只有自有页保留时打印 WARNING，因为真实 EXEC 卡死时最关键的是固定页。
   * 6.18 DTS 恢复 `kexec_trace_low@57f00000` `no-map`；loader 必保表恢复 `flight_recorder`；`test_reserved_check.py` 增加缺页即拒绝的用例。
3. **EXEC 的 trace 页处理（Low）**：自有页的 PA 在 `SET_BOOT` 之后已写进 Stage-2 `/memreserve/` 和磁盘，`EXEC` 不再重新分配，只做检查：无页返回 `-EINVAL`，与 boot window 重叠返回 `-EBUSY`，与段重叠返回 `-EFAULT`。检查放在分配 trampoline/页表之前，错误路径不再泄漏 3 个页。
4. **loader 的 DTB 尺寸余量（Low）**：trace `/memreserve/` 是在 `SET_BOOT` 之后才补进 DTB 的，DTB 因此会变长。为此 boot window 末端和自动放置的 initrd 起点都预留 `RD08_DTB_TRACE_SLACK`（64 B）。补丁失败、或补丁后会压到 initrd 或超出 window 时打印 WARN，不再静默。
5. **Set/Way 陷入可诊断（Medium）**：如果 EL2 设置了 `HCR_EL2.TSW`，`DC CISW` 会陷入，而 MMU 关闭后没有异常向量，结果是静默挂死。现做两处改动：trampoline 在 Set/Way 清理之前写入新阶段 `RD08_STAGE_TRAMP_CACHE_CLEAN`（6），`ramoops-dump` 给出对应名称和提示；`WDT_CANARY` 在屏蔽 IRQ 之后、武装 WDT 之前先跑一遍同样的 Set/Way 遍历，KERN_EMERG 日志会指明「日志停在这里 = set/way 陷入」。
6. **dead-man 不会再被 sync 卡住（Medium，修订 §9.6）**：改为 `sync & sleep 5; echo b > /proc/sysrq-trigger; sleep 2; reboot -f -n`。前台 `sync` 遇到 UBIFS/flash 卡顿会一直停在 D 状态；BusyBox 的 `reboot -f` 也会先 `sync()`，只有加 `-n` 才跳过。sysrq-b 直接复位，不经过 `device_shutdown()`。
7. **杂项**：删除 preinit 里没有任何地方读取的 `/tmp/.rd08_etc_overlay_ok`；修复 `REVIEW2_FOLLOWUP_EVIDENCE.md` 中指向已删除文档的链接。

未改：`READ_DIAG` 只允许 root 调用，且已限定在 RAM 范围，保持现状。review 里说 trampoline 注释「CPU1-3」有误，这一条是我判断错了：IPQ5322 是 4 核，注释正确。

仍需实机验证：固定页在原厂重启后能否保留，由新的 `wdt-canary` + `wdt-canary-result` 的 `fixed=yes/no` 直接测得。Set/Way 探测是否通过，看 canary 日志能否走到武装 WDT。

---

## 11. PR #3 二轮 review 修复（修订 §10.2，收口 P1/P2 与残余项）

针对 PR #3（`fbd3aaa`）的独立审阅，保留 §10 中已验证有效的改动（CI kmod harness 修复、WDT canary 中的 Set/Way 陷入探测、dead-man 有界 `sync`、EXEC 中 trace 页前置校验防 3 页泄漏），并收口全部 5 条新发现 + 1 条 regdb 补充 + 3 条残余项：

1. **彻底移除未持有固定地址 `0x57f00000` 写入（P1，修订 §10.2）**：`map_fixed_trace()` 仅排除少量符号与当前栈，不能排除 `rd08_alloc_node`、活跃页表、完整调用栈以及 canary 路径中仍在运行的设备 DMA。现已彻底删除 `map_fixed_trace()` 与 `RD08_TRACE_LOW_PHYS_ADDR`；模块只向 `alloc_safe_page()` 合法分配的自有页写入（并从最多 32 次探测中择取最低 PA 以尽量避开原厂 5.4 自顶向下分配，同时立即归还其余页），DTS 与 loader 必保表同步移除 `kexec_trace_low@57f00000`。
2. **`wdt-canary-result` 严格拆解三项事实且不再以 `PASS` / exit 0 放行（P1）**：`boot_id` 变化且自有页 stamp 留存只能证明「武装后发生了暖复位」，无法在无硬件复位源寄存器的原厂 5.4 上证明复位源一定是 KPSS WDT bite。现分别报告 `rebooted`、`trace_preserved`、`wdt_bite_confirmed=inconclusive`，留存时返回 `RESULT: INCONCLUSIVE`（退出码 `2`），未留存时返回 `RESULT: INCONCLUSIVE`（退出码 `4`，避开 `HostKeyError` 的 `3`），绝不再作为安全门禁返回 `PASS`。
3. **补齐 `host/rd08-bringup.py` 中 `cmd_verify_618()` / `cmd_dump_log()` 异常处理（P2）**：`cmd_boot_once()` 检测到新内核后调用 `cmd_verify_618()` / `cmd_dump_log()` 时，瞬态网络/SSH 传输异常在原 `deadline` 内重试，`HostKeyError` 统一返回 `3`，真实 `verify-618` 验收失败（非零返回码）直接传播不重试。
4. **独立 `attempt_id` 取代 `trace_pa` 兼任 session ID（P2）**：`struct rd08_kexec_boot` 新增 `uint64_t attempt_id`，`rd08-kexec-load` 每次 EXEC 从 `/dev/urandom` 生成唯一非零 64 位 ID，同步写入 `last_trace_pa`（`trace_pa=0x... attempt_id=0x...`）与 `trace.canary_ts`；`ramoops-dump` 与 `kexec-safe-boot.sh dump-log` 按 `attempt_id` 判定 `MATCH`/`STALE`，杜绝自有页 PA 复用误判。
5. **DTB 扩容后完整重跑地址与重叠校验（P2）**：`rd08-kexec-load` 在 `SET_BOOT` 前按 `patched_dtb_len + RD08_DTB_TRACE_SLACK` 预检 RAM 范围、reserved 与 kernel/initrd 重叠；`fdt_patch_chosen_ex()` 注入自有 trace 页 `/memreserve/` 后，按最终 `dtb_with_trace_len` 重跑完整 `validate_pa_range()`、kernel+BSS 重叠、initrd 重叠、`window_end` 及 `verify_stage2_reserved()`；任一校验失败直接报错复位并恢复副核，不再静默放行或提前宣称已加入 `/memreserve/`。
6. **`apply-rd08-port.sh` 缺少 `BD_IE_REGDB` 默认直接失败（补充）**：打包原始 BDF 生成 `board-2.bin` 时，若本地 `regdb-xiaomi_be6500-pro.bin` 与上游 `board-xiaomi_be6500.*`/`board-glinet_gl-be6500.*` 均无可用 `BD_IE_REGDB`，默认报错退出（除非显式设置 `RD08_ALLOW_MISSING_REGDB=1`），不再静默产出无 regdb IE 的容器。
7. **三项残余加固**：
   - `kmod/rd08_kexec.c` 新增 `g_ioctl_latch`（LL/SC 原子锁），串行化同一打开 fd 上的并发 `ioctl`（并发进入返回 `-EBUSY`）。
   - `openwrt/files/lib/preinit/75_rd08_isolated_overlay` 移除找不到 `${RD08_UBI_VOL:-data}` 卷时盲目回退 `${ubi_dev}_0` 的兜底，避免误挂载未知 UBI 卷。
   - `.github/workflows/build-rd08-6.18.yml` 新增 `pull_request` 触发的轻量 `stage1-tests` 任务（含 `qemu-aarch64` kmod harness），重型 `build-rd08` 保持仅在 `push: main` 与 `workflow_dispatch` 运行。

## 12. §11 的残留收尾

1. `kexec-safe-boot.sh wdt-canary` 的提示日志去掉了遗留的 `PASS ... (fixed low page and/or owned page)`，改为说明：能拿到的最好结果是 `INCONCLUSIVE rc=2` + `trace_preserved=yes`；没咬（FAIL）或路由器回不来时不要 boot-once。
2. README 第 5 步改为按退出码判断 canary 结果（2 / 4 / 1 或回不来），不再写「不通过就不要 boot-once」。README 目录树与 `docs/ARCHITECTURE.md` 中把 `0x57f00000` 当主黑匣子的描述，改为模块自有页 + `attempt_id`。
3. `rd08-kexec-load` 在 `SET_BOOT` 之后如果 `STATUS` 失败或 `trace_pa == 0`，直接报错、复位模块并恢复副核，不再静默跳过 `/memreserve/` 和 `last_trace_pa`。

## 13. PR #3 复审 3 项 P2 与收口修复

针对 PR #3（`ac82ee6`）复审发现的 3 项 P2 与低优先级项收口如下：

1. **统一区分 SSH 传输/密钥失败与远端命令退出码（P2）**：`host/rd08-bringup.py` 新增 `SSHTransportError`。`PureSSHv2Client.exec_cmd()` 在未收到 `exit-status` 时抛出 `SSHTransportError`（不再静默返回 `255`）；`--use-system-ssh` 在 `rc == 255` 时按 `stderr` 明确区分 `HostKeyError`（返回 `3`）与 `SSHTransportError`（在原 `deadline` 内重试）；`cmd_dump_log()` 不再于失败时落盘残缺日志，`cmd_boot_once()` 检查其返回值并重试传输失败。
2. **自有 trace 页双层避让 Stage-2 固件保留区（P2）**：`kmod/rd08_kexec.c` 的 `ensure_owned_trace_page()` 通过 `alloc_safe_page_bounded()` 将自有页严格限定在 `[RD08_SAFE_RAM_START, RD08_SAFE_RAM_END)`（`0x56300000..0x7e000000`），彻底避开原厂 RAM 与 Stage-2 `q6_region`/`wcss` 的 `[0x4d300000, 0x4d900000)` 交集；`tools/rd08-kexec-load.c` 在注入 `/memreserve/` 前额外用 `verify_trace_not_reserved()` 检查 Stage-2 DTB 全部活跃 `/reserved-memory` 与 `/memreserve/`，存在任何冲突即报错复位。
3. **trace 元数据落盘错误传播与可信日志恢复（P2）**：`write_text_file_synced()` 检查 `fsync()`、`close()` 并同步父目录项；显式指定 `--trace-pa-file` 时，写入失败默认中止 `EXEC`（除非显式传入 `--allow-trace-file-fail`）；`kexec-safe-boot.sh dump-log` 在 `last_trace_pa` 缺失时可从本次截断重写的 `last_boot.log` 成对恢复 `PA + attempt_id`。
4. **CI 拆分为独立轻量 workflow 与注释同步**：新增 `.github/workflows/stage1-tests.yml`（覆盖 `pull_request` 与 `push: main` 的全部代码/`host/**`/`tests/**`/`Makefile`），避免改单测触发 1.5 小时 OpenWrt 固件构建；清理 `scripts/kexec-safe-boot.sh` 顶部旧 `PASS` 注释并同步 PR #3 描述。
