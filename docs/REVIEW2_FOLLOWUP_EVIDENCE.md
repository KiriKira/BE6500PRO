# 第二轮 review 补充只读取证（6 项）+ 源码依据

> 来源：原厂 5.4.213 运行态只读查询（`/sys/firmware/fdt`、`dmesg`、`/sys`、`/proc/kallsyms`、`/proc/config.gz`、`/lib/firmware`、`/sys/kernel/debug/gpio`）。
> 未写设备、未加载模块、未触发 sysrq。对应 PR #1 第二轮评论（2026-12-19 07:27Z）。
> 文中引用的内核源码来自 `torvalds/linux` v5.4 标签。

---

## 0. 先说更正：R2 的源码依据

上一轮我在 `KEXEC_RISK_FROM_REVERSE_ENGINEERING.md`（PR #3 已删除该文档，见 [REVIEW_FIXES.md](REVIEW_FIXES.md) §9.10）里写「secondary cores 完全没停」是**错的**。源码在 `tools/rd08-kexec-load.c`：

```c
static int ensure_single_cpu0(void)
{
	FILE *fp;
	char buf[64] = {0};
	int cpu;

	for (cpu = 1; cpu < 8; cpu++) {
		char p[128];
		int fd;
		snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpu%d/online", cpu);
		fd = open(p, O_WRONLY);
		if (fd >= 0) {
			ssize_t w = write(fd, "0", 1);
			(void)w;
			close(fd);
		}
	}

	fp = fopen("/sys/devices/system/cpu/online", "r");
	...
	buf[strcspn(buf, "\r\n")] = '\0';
	if (strcmp(buf, "0") != 0) {
		fprintf(stderr, "ERROR: secondary CPUs still online ('%s')\n", buf);
		return -1;
	}

	return pin_cpu0_only();
}
```

调用点在 `do_exec` 分支（同文件 L471–478）：

```c
	if (do_exec) {
		printf("[loader] step 1: offlining secondary CPUs...\n");
		fflush(stdout);
		if (ensure_single_cpu0() != 0)
			return 1;
		printf("[loader] step 1 OK: CPU0 only\n");
```

我上一轮只 grep 了 `kmod/rd08_kexec.c` 和 `scripts/kexec-safe-boot.sh`，没搜 `tools/rd08-kexec-load.c`（它写的字面量是 `"0"` 到 `online`，函数名 `ensure_single_cpu0` 也不含 offline/hotplug 字样），所以漏判。`smp_send_stop()` 是 crash 路径，**按我原建议改反而有害**——已在风险文档里撤回 R2 / 改正 R4 / 降级 R5。

---

## 1. 原厂 FDT `/reserved-memory` 每个子节点的完整属性

从 `/sys/firmware/fdt`（57,344 B）解析，共 **16 个子节点**（含 dma pool）。列：节点名 → reg + size、status、no-map、reusable、compatible、phandle。

| 节点 | reg (addr + size) | status | no-map | reusable | compatible | phandle |
|---|---|---|---|---|---|---|
| `dma_pool0@0` | **无 reg**，`size = 0x900000` | `disabled` | ✔ | — | `shared-dma-pool` | 0x2b |
| `dma_pool1@1` | **无 reg**，`size = 0x900000` | `ok` | ✔ | — | `shared-dma-pool` | 0x27 |
| `m3_dump@4cc00000` | 0x4cc00000 + 0x100000 | (缺省) | ✔ | — | — | 0x35 |
| `mlo_global_mem_0@0x4db00000` | 0x4db00000 + 0x1100000 | (缺省) | ✔ | — | — | — |
| `q6_caldb_region@4ce00000` | 0x4ce00000 + 0x500000 | (缺省) | ✔ | — | — | 0x37 |
| `q6_etr_dump@1` | 0x4cd00000 + 0x100000 | (缺省) | ✔ | — | — | 0x36 |
| `qcn9224_pcie0@4ec00000` | 0x4ec00000 + 0x3200000 (50 MB) | **`disabled`** | ✔ | — | — | 0x30 |
| `qcn9224_pcie1@51e00000` | 0x51e00000 + 0x3200000 (50 MB) | `ok` | ✔ | — | — | 0x32 |
| `rsvd1@56200000` | 0x56200000 + 0x80000 | (缺省) | ✔ | — | — | — |
| `rsvd2@56280000` | 0x56280000 + 0x80000 | (缺省) | ✔ | — | — | — |
| `sbl@4A500000` | 0x4a500000 + 0x100000 | (缺省) | ✔ | — | — | — |
| `smem@4A800000` | 0x4a800000 + 0x100000 | (缺省) | ✔ | — | — | 0x1c |
| `tz@4A600000` | 0x4a600000 + 0x200000 | (缺省) | ✔ | — | — | — |
| `tzapp@49B00000` | 0x49b00000 + 0x600000 | (缺省) | ✔ | — | — | 0x57 |
| `uboot@4A100000` | 0x4a100000 + 0x400000 | (缺省) | ✔ | — | — | — |
| `wcnss@4a900000` | 0x4a900000 + 0x2300000 (35 MB) | (缺省) | ✔ | — | — | 0x2e |

- **没有任何节点带 `reusable`**；只有 `dma_pool*` 带 `compatible`。
- `status` 缺省 = 启用。显式 `disabled` 的只有 `dma_pool0@0` 与 `qcn9224_pcie0@4ec00000`。
- **两个 dma pool 只有 `size`（0x900000）没有 `reg`** —— 不是固定地址；评论里写的「dma_pool1@7f700000」是推断名，FDT 里节点名是 `dma_pool1@1`。实际落点需看 `/proc/iomem` 的 high reserved 区段（见下）。
- `/memreserve`（FDT 头，与 reserved-memory 独立）：**唯一一条 `addr=0x484ef000, size=0xe000`**。

`/proc/iomem` 中 high 段 reserved（对应 dma pool/动态保留，供对照）：

```
7e4f4000-7e674fff / 7e675000-7e6d4fff / 7e6d7000-7e6d7fff / 7e6d8000-7e947fff
7ea23000-7ea47fff / 7ea87000-7eb57fff / 7ec17000-7f6b7fff
7f6b8000-7f6f2fff / 7f6f3000-7f6fffff
```

---

## 2. 复位原因 / download / crashdump cookie

`dmesg | grep -iE 'reset|reason|wdt|watchdog|pon|dload|download|crashdump|tcsr'` 结果：

- **没有** `reset_reason` / `boot_reason` / `pon` 这类复位源行。
- 只有 `mhi_reset_data_chan ...`（MHI 数据通道复位，与 boot reason 无关）和 `mlme-assoc reason=...`（Wi-Fi 关联，无关）。
- 另有 `rd08_kexec: dry-run WDT regs base=... EN=0x1 STS=0xee6e BARK=0xe2900 BITE=0xea600`（之前我们自己 dry-run 打的）。
- cnss 下载日志：`IPQ5332/regdb.bin` 25656、`IPQ5332/bdwlan.b12` 63488、`IPQ5332/caldata.bin` 131072、`qcn9224/regdb.bin` 25656、`qcn9224/bdwlan.b0002` 100352、`qcn9224/caldata_2.bin` 184320。

逐个只读节点：

| 路径 | 结果 |
|---|---|
| `/sys/module/msm_poweroff/parameters/download_mode` | **不存在** |
| `/sys/kernel/dload/dload_mode` | **不存在** |
| `/sys/module/*` grep `poweroff|dload|download` | 无匹配 |
| `/sys/bus/platform/devices/*` grep `dload|reset|download` | 无匹配 |
| `/proc/kcore` | **不存在** |
| `/sys/kernel/vmcoreinfo` | **不存在** |

`/proc/cmdline` 完整：

```
ubi.mtd=rootfs_1 root=mtd:ubi_rootfs rootfstype=squashfs cnss2.enable_mlo_support=1 rootwait uart_en=1
```

无 `reset_reason=` / `boot_reason=` 参数。

watchdog 节点（`/proc/device-tree/soc/watchdog@b017000`）：

```
compatible = "qcom,kpss-wdt"
reg        = <0x0b017000 0x1000>
interrupts = <0 3 1>
clocks     = <0x0c>          (phandle 12)
name       = "watchdog"
```

- **没有 `timeout-sec`**、没有 `status`（= 启用）、没有 clock-names。
- 结论：**读不到硬件 reset reason，也没有 download 模式节点**。`wdt-canary` 想靠「复位原因」区分真 WDT 咬 vs 人工断电，在这个固件上没有现成接口；只能沿用 boot_id 变化 + WDT 状态寄存器的组合判断（或看 BARK/BITE 计数）。

---

## 3. `/proc/kallsyms` 符号与 sysctl，以及「查不到的符号还能从哪拿」

### 3.1 查到的（全是 `T` 文本符号）

```
ffffffc0100a1860 T __flush_dcache_area
ffffffc0100a1f58 T __ioremap
ffffffc0100a1f70 T iounmap
ffffffc0103ca844 T gic_cpu_if_down
ffffffc01048f598 T device_shutdown
ffffffc01049295c T syscore_shutdown
```

`kptr_restrict = 0`，地址可读。

### 3.2 查不到的：`__cpu_online_mask`、`kexec_in_progress`

```
grep -cE " (__cpu_online_mask|kexec_in_progress)$" /proc/kallsyms   → 0, 0
```

全文件里非文本类型（`B/D/R/d/b/r`）的符号**只有 1 个**。原因：

```
CONFIG_KALLSYMS=y
CONFIG_KALLSYMS_UNCOMPRESSED=y
# CONFIG_KALLSYMS_ALL is not set     ← 关键
CONFIG_KALLSYMS_BASE_RELATIVE=y
CONFIG_KEXEC, CONFIG_KEXEC_FILE, CONFIG_CRASH_DUMP, CONFIG_HIBERNATION all not set
```

`KALLSYMS_ALL=n` ⇒ `/proc/kallsyms` 和 `kallsyms_lookup_name()` 只含文本符号，数据符号一律查不到。

内核源码原文（v5.4）：

```c
/* kernel/cpu.c:2299 */
struct cpumask __cpu_online_mask __read_mostly;
EXPORT_SYMBOL(__cpu_online_mask);

/* kernel/kexec_core.c:54 */
bool kexec_in_progress = false;
```

两者性质不同：

| 符号 | 5.4 源码位置 | 本内核 |
|---|---|---|
| `__cpu_online_mask` | `kernel/cpu.c:2299` `struct cpumask __cpu_online_mask __read_mostly;` + `EXPORT_SYMBOL(__cpu_online_mask);` | **存在**，但数据符号 ➜ kallsyms 查不到 |
| `kexec_in_progress` | `kernel/kexec_core.c:54` `bool kexec_in_progress = false;`（仅 `CONFIG_KEXEC_CORE` 时编译） | **大概率根本没编进内核**：`/proc/kallsyms` 里与 kexec 相关的只有 3 个 weak stub（`__arm64_sys_kexec_load` / `__arm64_compat_sys_kexec_load` / `__arm64_sys_kexec_file_load`），没有任何 `kernel_kexec`/`machine_kexec` 等文本符号 |

### 3.3 「有没有别的位置」—— 逐一查过

| 可能位置 | 结果 |
|---|---|
| `/proc/kcore` | **不存在** |
| `/sys/kernel/vmcoreinfo` | **不存在** |
| `/dev/kmem` | **不存在**（只有 `/dev/mem`，且 `STRICT_DEVMEM=y`） |
| `/proc/kallsyms` 数据符号 | 1 个，不是它俩 |
| 内核内存里扫名字 | 不可行：内核镜像里的符号名区不可直接按字符串搜（`/proc/kallsyms` 是唯一文本来源） |

**可行的替代：**

1. **`__cpu_online_mask`**：
   - 等价信息在 `/sys/devices/system/cpu/online`（当前 `0-3`），loader 的 `ensure_single_cpu0()` 已经用它做了「online == "0"」校验；
   - 它是 `EXPORT_SYMBOL`（非 `_GPL`），且 `CONFIG_MODVERSIONS=n` ⇒ **模块里直接 `extern struct cpumask __cpu_online_mask;` 引用，加载时由 module loader 经 `__ksymtab` 解析**，不依赖 `kallsyms_lookup_name`。这条可行，但需要改 freestanding 模块的链接方式（要加未定义符号引用）。
   - 否则就继续用 sysfs 检查（现状已足够）。
2. **`kexec_in_progress`**：
   - **没有别的位置可拿**——该对象在本内核里不存在（没编译 `/kernel/kexec_core.c`）。
   - 它的用途只是让原厂 `pci_device_shutdown()` 去清 PCIe bus-master，拿不到就回退到 quiesce 路径：`/sys/bus/pci/devices/0001:01:00.0/driver -> .../drivers/cnss_pci`（存在），可以 unbind / remove 该端点。PR #2 的 quiesce「stop remoteproc + remove PCIe endpoint」已经覆盖了这条回退。

### 3.4 sysctl

| 项 | 值 |
|---|---|
| `/proc/sys/kernel/sysrq` | `1` |
| `/proc/sysrq-trigger` | 存在（`--w-------` root） |
| `softlockup_panic` | **不存在** |
| `hung_task_panic` | **不存在** |
| `panic_on_rcu_stall` | `0` |

---

## 4. PCIe 端点 + lsmod

`/sys/bus/pci/devices/`：

```
0001:00:00.0 vendor=0x17cb device=0x1005 class=0x060400   (PCI bridge; domain 1)
0001:01:00.0 vendor=0x17cb device=0x1109 class=0x028000   (network controller, QCN9224)
```

- `lspci`：**不存在**（`no-lspci`）。
- `0001:01:00.0` 的绑定：`driver -> ../../../../../../../bus/pci/drivers/cnss_pci` ⇒ quiesce 解绑对象是 `cnss_pci`。
- `class = 0x028000` 与「`0x0280*` network controller」一致；vendor `0x17cb`（Qualcomm），device `0x1109`。

`lsmod` 中 wifi / cnss / ecm / nss / ppe / qca / ath / umac / qdf / spectral 相关（全量，按 lsmod 顺序）：

```
ath_pktlog                28672  0
cfg80211                 286720  4 qca_ol,qca_spectral,umac,qdf
ecm                     1085440  1 ecm_wifi_plugin
ecm_wifi_plugin           16384  0
emesh_sp                  73728  1 ecm
ipq_cnss2                364544  1 qca_ol
qca_mcs                   49152  1 ecm
qca_nss_dp               114688  2 qca_nss_ppe_ds,qca_nss_ppe_vp
qca_nss_eip               57344  0
qca_nss_macsec           151552  0
qca_nss_ppe              323584 11 ecm,wifi_3_0,qca_nss_ppe_tun,qca_nss_ppe_pppoe_mgr,qca_nss_ppe_lag,qca_nss_ppe_ds,qca_nss_ppe_vp,qca_nss_ppe_bridge_mgr,qca_nss_ppe_vlan,qca_nss_dp,qca_nss_ppe_rule
qca_nss_ppe_bridge_mgr    32768  0
qca_nss_ppe_ds            24576  1 wifi_3_0
qca_nss_ppe_gretap        16384  0
qca_nss_ppe_lag           20480  0
qca_nss_ppe_mapt          16384  0
qca_nss_ppe_pppoe_mgr     16384  0
qca_nss_ppe_rule          16384  1 qca_nss_sfe
qca_nss_ppe_tun           28672  4 qca_nss_ppe_tunipip6,qca_nss_ppe_vxlanmgr,qca_nss_ppe_mapt,qca_nss_ppe_gretap
qca_nss_ppe_tunipip6      16384  0
qca_nss_ppe_vlan          32768  2 qca_nss_ppe_lag,qca_nss_ppe_bridge_mgr
qca_nss_ppe_vp            61440  3 umac,qca_nss_ppe_tun,qca_nss_ppe_ds
qca_nss_ppe_vxlanmgr      20480  0
qca_nss_sfe              323584  1 ecm
qca_ol                  2445312  2 monitor,wifi_3_0
qca_spectral             192512  1 qca_ol
qca_ssdk                1880064  2 qca_nss_dp,qca_nss_ppe
qdf                      651264  7 ath_pktlog,monitor,wifi_3_0,smart_antenna,qca_ol,qca_spectral,umac
umac                    5599232  9 ecm_wifi_plugin,ath_pktlog,monitor,wifi_3_0,smart_antenna,qca_ol,qca_spectral,telemetry_agent
wifi_3_0                1646592  2 ecm_wifi_plugin,monitor
```

（另有依赖相关的 `ip_gre`、`ip6_tunnel`、`nat46`、`vxlan`、`l2tp_ppp`、`miwifi_xtcounter`、`miwifi_xthostset`、`mem_manager`、`ppp_mppe` 等；lsmod 总行数 241。）

---

## 5. regdb.bin 校验与 QCN9224 chip_id

```
23e59892a138a632980bdb234b1f0546c5e0d35fd795e3525ad8127ee610c916  /lib/firmware/IPQ5332/WIFI_FW/regdb.bin
23e59892a138a632980bdb234b1f0546c5e0d35fd795e3525ad8127ee610c916  /lib/firmware/IPQ5332/WIFI_FW/qcn9224/regdb.bin
```

两个文件**完全相同**，都是 25,656 B（sha256 一致）。⇒ `board-2.bin` 里的 `BD_IE_REGDB` 可以只放一份同样的 regdb。

`dmesg` 里两边都打印了 `Downloading BDF: .../regdb.bin, size: 25656`（内置 `IPQ5332/regdb.bin`，QCN `qcn9224/regdb.bin`）。

`chip_id`：

```
cnss[2]  (内置):  chip_id: 0x0, chip_family: 0xb, board_id: 0xff, soc_id: 0x201a0101, fw_version: 0x1106ffff, fw_build_timestamp: 2023-10-13 09:26
cnss[38] (QCN9224_PCI1): chip_id: 0x0, chip_family: 0xb, board_id: 0xff, soc_id: 0x401a2200, fw_version: 0x1106ffff, fw_build_timestamp: 2023-10-13 08:55
```

- **两个射频的 `chip_id` 都是 0** ⇒ board-2 的 `qmi-chip-id=0` 两边都对。
- `board_id` 上报是 `0xff`（固件上报值），DT 的 `qcom,board_id`（18 / 2）才是 board-2 匹配用的。

---

## 6. GPIO48 占用核查

- **FDT 里没有任何节点引用 GPIO48**。所有 GPIO 引用只有：
  - `soc/pcie@10000000/perst-gpio` → GPIO 44
  - `soc/pcie@18000000/perst-gpio` → GPIO 47
  - `soc/pcie@20000000/perst-gpio` → GPIO 38
  - `soc/wifi@c0000000/led-gpio` → GPIO 36
  - 全部 FDT 无 `wake-gpios` / `wake` 属性（前面已确认）。
- `/sys/kernel/debug/gpio`：

```
gpio47  : out high func0 8mA pull up     ← pcie1 perst，已被驱动占用（out）
gpio48  : in  high func0 2mA pull down   ← 未被任何驱动 claim，只是 pinctrl 默认态
```

⇒ **GPIO48 当前空闲**，6.18 的 `ipq5332-common-wifi.dtsi` 把它配成 `pcie1` 的 `wake-gpios` 不会和原厂外设冲突。
