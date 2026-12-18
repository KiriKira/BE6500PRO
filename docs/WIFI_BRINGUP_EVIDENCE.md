# RD08 Wi-Fi bring-up 只读取证（回应 PR #1 评论 5 项）

> 来源：原厂 5.4.213 运行态只读查询（`/proc/device-tree`、`/sys/firmware/fdt`、`/dev/mtd16ro`、`/lib/firmware`、`/sys/class/remoteproc`、`dmesg`）。
> 未做任何写入。设备仍在原厂稳态。

---

## 1. 原厂 DTB 的 wifi / pcie 节点

### PCIe 控制器（3 个，只有 1 个启用）

| 节点 | pci-domain | lanes | perst-gpio | status |
|---|---|---|---|---|
| `soc/pcie@20000000` | 0 | 1 | GPIO 38（flag=1 → active low） | **disabled** |
| `soc/pcie@18000000` | 1 | 2 | GPIO 47（flag=1 → active low） | **ok** |
| `soc/pcie@10000000` | 2 | 1 | GPIO 44（flag=1 → active low） | **disabled** |

- `pcie@18000000` 带子节点 `pcie1_rp` 与 `pcie1_rp/qcom,mhi@1`（`qrtr_node_id = 0x31`）
- `pcie@20000000` 带 `pcie0_rp/qcom,mhi@2`（`qrtr_node_id = 0x30`）
- `pcie@10000000` 带 `pcie2_rp`（无 mhi 子节点）
- **没有 `wake-gpios` 属性**（整个 FDT 里没有该字段）

### Wi-Fi 节点（4 个，2 个启用）

| 节点 | compatible | board_id | base-addr | status |
|---|---|---|---|---|
| `soc/wifi@c0000000` | `qcom,cns-pci-qca5332` / `qcom,ipq5332-wifi` | **0x12** (18) | 内置 WCSS | **ok** |
| `soc/wifi1@f00000` | `qcom,cns-pci-qcn9224` | **0x15** (21) | 0x4ec00000 | **disabled** |
| `soc/wifi2@f00000` | `qcom,cns-pci-qcn9224` | **0x2** (2) | 0x51e00000 | **ok** |
| `soc/wifi3@f00000` | `qcom,cns-pci-qcn9160` | — | — | disabled |

`wifi2`（启用的 QCN9224）节点细节：

```
base-addr       0x51e00000      m3-dump-addr   0x53a00000
etr-addr        0x53b00000      caldb-addr     0x53c00000
pageable-addr   0x54400000      hremote-size   0x1c00000
pageable-size   0xc00000        caldb-size     0x800000
interrupt-bmap  0x100512        qrtr_node_id   0x31
board_id        0x2             status         ok
```

内置射频 `wifi@c0000000` 细节：

```
reg             0xc0000000 + 0x1000000
qcom,bdf-addr   0x4b500000
qcom,caldb-addr 0x4ce00000     caldb-size 0x500000
qcom,board_id   0x12
led-gpio        GPIO 36          qcom,coex-mode 2
```

**结论：只有一块 QCN9224**，走 `pcie1@18000000`（domain 1）、PERST = **GPIO 47**、board_id = **2**。

佐证：`/sys/class/remoteproc/` 只有一个 QCN 实例 `QCN9224_PCI1`；BDF 文件只有 `bdwlan.b0002`，没有 `b15`（见 §3）。

→ `wifi1` + `wifi2` 两个 QCN9224 节点是同一张卡落在两个 PCIe 域上的候选描述，原厂把 `pcie0` 那条（`qcn9224_pcie0@4ec00000`，reserved-memory 也是 disabled）整条关掉了。**6.18 的 `ipq5332-common-wifi.dtsi` 只接一个 PCIe 射频是对的**，不需要补 `pcie0`/`wifi2`。

→ 仓库 DTS 里 `wifi1` 的 `board-id=2` **刚好是对的**（命名的 `wifi1` 对应原厂启用的 `wifi2`）。

---

## 2. 原厂 `0:ART` 校准数据偏移

`mtd16` = `0:ART`，2 MiB，只有 5 段非 0xFF：

```
0x000000 - 0x000018   MAC（a4:a9:30:...）
0x001000 - 0x010a38   内置射频 cal 数据   ← 起址 0x1000
0x026800 - 0x03f238   QCN9224 cal 数据    ← 起址 0x26800
```

对应运行时提取文件已验证：

| 文件 | 大小 | 对应 |
|---|---|---|
| `/tmp/IPQ5332/caldata.bin` | 131,072 B = **0x20000** | ART `0x1000`，size `0x20000` |
| `/tmp/qcn9224/caldata_2.bin` | 184,320 B = **0x2d000** | ART `0x26800`，size `0x2d000` |

**与 BE6500 非 Pro（RN02）的参数完全一致**：`0x1000/0x20000` 与 `0x26800/0x2d000`。

（`/lib/firmware/IPQ5332/caldata.bin` 与 `qcn9224/caldata_2.bin` 都是指向 `/tmp/...` 的符号链接，由原厂启动脚本从 ART 拷出。）

---

## 3. 原厂 BDF 与 `qcom,board-id`

**原厂不使用合并的 `board-2.bin`**，而是按 board_id 命名的独立 BDF 文件：

| 文件 | 大小 | board_id |
|---|---|---|
| `/lib/firmware/IPQ5332/WIFI_FW/bdwlan.b12` | 63,488 B | **0x12** = 18 → 内置射频 |
| `/lib/firmware/IPQ5332/WIFI_FW/qcn9224/bdwlan.b0002` | 100,352 B | **0x2** = 2 → QCN9224 |

- **没有 `bdwlan.b15`** → 与 `wifi1`（board_id 0x15，disabled）一致，进一步证明确实只用一张 QCN9224。
- DTB 里 `qcom,board_id`：内置 = `0x12`，启用的 QCN9224 = `0x2`，禁用节点 = `0x15`。

→ 生成 `ipq-wifi-xiaomi_be6500_pro` 时，QCN9224 这个 board-id 应取 **2**（不是参考板 `gl-be6500` 的 21）。

---

## 4. 原厂固件版本

**`/lib/firmware/ath12k/` 目录不存在**。原厂（QSDK 私有驱动）的固件在：

```
/lib/firmware/IPQ5332/WIFI_FW/
  q6_fw0.b00..b11 / q6_fw0.mdt / q6_fw0.flist
  q6_fw1.b00,b01,b02,.flist,.mdt
  iu_fw.b00,b01,b02,.flist,.mdt
  Data.msc, regdb.bin, firmware_rdp_feature.ini
  bdwlan.b12
  qcn9224/
    amss.bin            7,208,960 B
    m3.bin                421,888 B
    bdwlan.b0002          100,352 B
    regdb.bin              25,656 B
    rxgainlutSKY_6G.bin     6,244 B
    fw_ini_cfg.bin            689 B
    qdss_trace_config.bin   5,218 B
    Data.msc            1,118,060 B
```

`q6_fw0.flist` 的首行：

```
build/ms/bin/5332.wlanfw.eval/PIL_IMAGES/q6_fw0.b00
```

→ **`5332.wlanfw.eval`**，eval 构建。

运行态 `dmesg` 读到的固件版本（cnss 行）：

```
chip_id 0x0, chip_family 0xb, soc_id 0x401a2200, board_id 0xff
fw_version 0x1106ffff   fw_build_timestamp 2023-10-13 08:55
otp_version 0x0          bdf_dnld_method 1
```

```
FW Build Version (Ext.) = 369098823
HDL Version: 7.1
BDF version: 2   CAL version: 2
```

**与 6.18 ath12k 的 ABI 兼容性：未验证。** ath12k 期望 `ath12k/IPQ5332/hw1.0/` 下的 `q6_fw0.mdt` 等文件名（文件本身可复用），需要对照 6.18 `drivers/net/wireless/ath/ath12k` 的 firmware API 版本号确认。这是 go/no-go 里仍属未知的一项。

---

## 5. 原厂 `remoteproc` 状态

```
/sys/class/remoteproc/:
  d100000.remoteproc       : running
  4ab000.remoteproc_pd1    : running
  QCN9224_PCI1             : running
```

三个都在 `running`。Stage-1 侧可以通过 `echo stop > /sys/class/remoteproc/<name>/state` 尝试让 Q6/WCSS 回到 offline（走 PAS shutdown），但这属于写操作，本次未执行、也未验证返回。

---

## 结论（go/no-go 相关）

- **Wi-Fi 不是硬堵**：硬件组合 = 内置 IPQ5332 WCSS + **一块 QCN9224**（pcie1 / domain1 / GPIO47）。
- 6.18 现有 `ipq5332-common-wifi.dtsi` 的单 PCIe 射频结构在这里是匹配的。
- 仍未知的两项：**ath12k 与 `5332.wlanfw.eval` 的 ABI**（§4）、**PAS shutdown / 重新上电是否干净**（§5）。
- TBD：`ath12k` 在 Stage-2 重新 probe 时 PCIe 是否已复位（对应风险 R3）。
