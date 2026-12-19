# RD08 原厂 U-Boot 逆向记录（只读取证）

> 状态：**纯取证记录**。本文只归档一次独立只读逆向得到的**客观事实**（反汇编、FDT、`/proc/iomem`、镜像结构），不含任何对热引导方案的风险推断。
> 基于这些证据推出的结论与修复，见 [REVIEW_FIXES.md](REVIEW_FIXES.md)。
> 取证方式：SSH root shell 只读 dump（`dd if=/dev/mtdXro`、`cat /sys/firmware/fdt`）+ 本地离线反汇编（capstone ARM/Thumb）。
> 未对设备做任何写入；未 dump 任何含凭据的分区内容到仓库。

---

## 1. 平台与分区布局

```
SoC        : Qualcomm IPQ5332（/proc/device-tree/compatible = qcom,ipq5332-ap-mi01.2）
Kernel     : 5.4.213 aarch64，MiWiFi/OpenWrt 魔改
存储       : NAND，erasesize 0x20000，mtd 35 个物理分区 + UBI 卷
Bootloader : U-Boot（QSDK，32-bit ARM Thumb2 ELF，载入 0x4a400000）
```

关键分区（`/proc/mtd`）：

| mtd | 名称 | 大小 | 说明 |
|---|---|---|---|
| 2 | `0:MIBIB` | 0x100000 | Qualcomm 分区表 |
| 3/4 | `0:BOOTCONFIG` / `_1` | 0x80000 | A/B 槽选择（magic `a0a1a2a3`） |
| 5/6 | `0:QSEE` / `_1` | 0x380000 | TrustZone |
| 7/8 | `0:DEVCFG` / `_1` | 0x80000 | QSEE/PIL 配置（ELF64，尾部挂小米证书链） |
| 13 | `0:APPSBLENV` | 0x80000 | **U-Boot 环境变量，单份无备份** |
| 14/15 | `0:APPSBL` / `_1` | 0x180000 | **U-Boot 本体** |
| 19/20 | `rootfs` / `rootfs_1` | 0x2d00000 | 根文件系统（A/B） |
| 29 | `kernel`（UBI 卷） | 0x3b1bdc | 内核镜像 |
| 30 | `ubi_rootfs` | 0x1fd9000 | 当前根 |

UBI：`ubi0` 卷 0 = `kernel`（static，3,873,756 B），卷 1 = `ubi_rootfs`（dynamic）。

## 2. U-Boot 环境变量

`nvram` 即 U-Boot env，落在 `0:APPSBLENV`（`/dev/nvram` 是它的字符设备封装）。CRC 结构已验证：

```
头部 4 字节 = crc32(数据区[0x04:0x10000])
实测 0xd9ce8d17 == 头部值，[0x10000:0x80000] 全 0xFF（单 block 使用）
```

**只有 CRC32，没有签名**。任何能写 mtd13 的进程都能改全部变量（CRC 由 `nvram commit` 重算）。

结构性变量（已脱敏，不列 SN/MAC/密钥类）：

```
bootcmd=bootmiwifi          bootdelay=5         boot_wait=on
bootargs=ubi.mtd=rootfs_1 root=mtd:ubi_rootfs rootfstype=squashfs cnss2.enable_mlo_support=1 rootwait
uart_en=1                   ssh_en=1            telnet_en=1
ipaddr=192.168.31.1         serverip=192.168.31.100   netmask=255.255.255.0
flag_boot_rootfs=1          flag_boot_success=1  flag_last_success=1
mtdids=nand0=nand0          machid=8060001       model=RD08
fdt_high=0x48500000         fdtcontroladdr=0x4a4f4004
```

U-Boot 内建默认环境（`bootcmd=bootipq`、`bootdelay=5`、`baudrate=115200`）也在 APPSBL 中硬编码——即 env CRC 损坏时会回退到 `bootipq`。

## 3. 命令表（86 条，从 `cmd_tbl_t` 数组解析）

命令表位于 `0x4a465e20` 起，条目 20 字节（name/maxargs/repeatable/cmd/usage）。摘要：

```
网络 : tftpboot bootp dhcp nfs ping tftpput
启动 : bootm bootz bootelf bootvx bootmiwifi go run
存储 : nand ubi sf mmc mmcinfo fatload fatwrite nboot
环境 : setenv printenv saveenv editenv env
内存 : md mm mw cp cmp crc32 base loop mtest
安全 : secboot_image_check fuse_qcn9224
其它 : reset sleep pci i2c uart smeminfo chpart mtdparts
```

`secboot_image_check` 的 usage 原文（自证验签是独立可选步骤）：

```
check image signature. usage: tftpboot 0x44000000 miwifi_*_full_all.bin && secboot_image_check 0x44000000
```

## 4. `do_bootmiwifi` 控制流

入口 `0x4a402ffc`（Thumb），命令表登记 `maxargs=2`。

```
do_bootmiwifi:
  run_command("setenv fdt_high 0x48500000")        ; 0x4a403000
  if (ret) return 1
  slot = 0
  ret  = scm_call(svc=8, cmd=7, &slot)              ; 0x4a401b48
  if (ret == -0x5f)      goto unsigned_path
  if (ret != 0)          return
  if (slot == 1)         goto signed_path
  else                   goto unsigned_path

signed_path:                                        ; 打印 "do_bootmiwifi: do_boot_signedimg"
  r0 = do_boot_signedimg(0x50000000)                ; 0x4a4029bc
  ...

unsigned_path:                                      ; 打印 "do_bootmiwifi: do_boot_unsignedimg"
  if (factory_check() != 0) { print("System is in factory mode. U-Boot BOOT ERROR!"); hang }
  run_command("setenv mtdids ...; ubi part fs; ubi read 0x50000000 kernel")
  bootm 0x50000000                                  ; 0x4a4029bc 之后直接 bootm
```

`do_boot_signedimg`（`0x4a4029bc`）内部：

```
读 nvram flag_boot_rootfs
scm_call(svc=1, cmd=0x22, …)      → 失败打印 "Partition info authentication failed" → BUG()
ubi read … kernel
解析镜像 + 重设 mtdparts
scm_call(svc=1, cmd=0x1e, img)    → 失败打印 "Kernel image authentication failed" → BUG()
```

**结论：内核验签在 TEE 内完成（SCM `svc=1, cmd=0x1e`），不是 U-Boot 本地算 hash，也不是 uImage CRC。**
源码位置字符串：`board/qca/arm/common/cmd_bootmiwifi.c:0x33a`（分区）/`:0x380`（内核）。

`unsigned_path` 存在，但由 `slot` 决定；`slot` 来自安全世界。因此 **secure boot 已烧的机器永远走 signed 分支**，unsigned 分支是给未烧熔丝设备用的。

## 5. 内核镜像结构

`/dev/ubi0_0` 只读 dump，3,873,756 B：

```
ELF32 / EM_ARM / EXEC，entry 0x0
  PT_LOAD  off=0x003000  vaddr=0x44000000  filesz=0x3abbdc
  尾部 12,288 B (0x3aebdc..) = 第二个 ELF（签名容器）
```

尾部签名容器内是 X.509 链（明文可读）：

```
MIWIFI ROOT CA0 → GENERAL MIWIFI ATTESTATION CA1 → 设备证书
有效期 2023-09-13 .. 2123-08-20；含 RSA 公钥与签名字段
```

即：签名是**外挂在镜像尾部**的，`bootm`/`bootelf`/`go` 不会读取它。

## 6. secure boot 状态（实测）

```
/sys/devices/system/qfprom/qfprom0/authenticate = 1
/proc/xiaoqiang/secboot_enable               = 1
/proc/xiaoqiang/ft_mode                      = 0
```

熔丝已烧。含义：
- `0:APPSBL`（U-Boot 本体）由 QSEE 校验 → **刷第三方 U-Boot 必砖，且无 UART 时只能拆机短接**
- 内核验签由 TEE 执行，公钥在 QSEE 内，无法伪造签名

## 7. 原厂设备树与内存布局取证

全部来自 `cat /sys/firmware/fdt`（57,344 B）与 `cat /proc/iomem`，只读 dump、离线解析。

### 7.1 原厂 `reserved-memory`（16 子节点；全部带 `no-map`，无 `reusable`，完整属性见 [REVIEW2_FOLLOWUP_EVIDENCE.md](REVIEW2_FOLLOWUP_EVIDENCE.md) §1）

```
tzapp@49B00000              6.0 MB      0x49b00000 - 0x4a100000  (no-map)
uboot@4A100000              4.0 MB      0x4a100000 - 0x4a500000  (no-map)
sbl@4A500000                1.0 MB      0x4a500000 - 0x4a600000  (no-map)
tz@4A600000                 2.0 MB      0x4a600000 - 0x4a800000  (no-map)
smem@4A800000               1.0 MB      0x4a800000 - 0x4a900000  (no-map)
wcnss@4a900000             35.0 MB      0x4a900000 - 0x4cc00000  (no-map)
m3_dump@4cc00000            1.0 MB      0x4cc00000 - 0x4cd00000  (no-map)
q6_etr_dump@1               1.0 MB      0x4cd00000 - 0x4ce00000  (no-map)
q6_caldb_region@4ce00000    5.0 MB      0x4ce00000 - 0x4d300000  (no-map)
mlo_global_mem_0@0x4db00000 17.0 MB     0x4db00000 - 0x4ec00000  (no-map)
qcn9224_pcie0@4ec00000     50.0 MB      0x4ec00000 - 0x51e00000  (no-map, status="disabled")
qcn9224_pcie1@51e00000     50.0 MB      0x51e00000 - 0x55000000  (no-map, status="ok")
rsvd1@56200000              0.5 MB      0x56200000 - 0x56280000  (no-map)
rsvd2@56280000              0.5 MB      0x56280000 - 0x56300000  (no-map)
dma_pool0@0                 9.0 MB      无固定 reg，仅 size=0x900000 (no-map, status="disabled")
dma_pool1@1                 9.0 MB      无固定 reg，仅 size=0x900000 (no-map, status="ok", 运行态动态分配)
```

### 7.2 `/memreserve/` 与 `/proc/iomem` 事实

```
/memreserve/        0x484ef000 + 0xe000            (56 KiB = 57,344 B，即原厂 FDT 自身; iomem: 484ef000-484fcfff : reserved)
低端内核保留         0x40ac0000 - 0x40b4ffff        (576 KB : reserved)
MemTotal            883956 kB
System RAM          40000000-49afffff / 4d300000-4dafffff / 4ec00000-51dfffff
                    55000000-561fffff / 56300000-7f6fffff
高端 memblock 保留   0x7e4f4000 - 0x7f6fffff        (原厂 5.4 启动时顶向下 memblock 分配)
dma_pool1@1 动态落点 0x7f700000 - 0x7fffffff        (9 MiB，由原厂内核动态分配，非 FDT 固定 reg)
```

> 说明：`0x4ec00000-0x51dfffff` 在 `/proc/iomem` 中显示为普通 `System RAM`，是因为原厂 FDT 中 `qcn9224_pcie0@4ec00000` 为 `status="disabled"`，原厂内核忽略了该节点（并非隐藏硬件保留）。`0x55000000-0x561fffff` 同样为空闲 RAM。

### 7.3 PSCI / secondary core 事实

```
/proc/device-tree/psci/method = smc
CONFIG_ARM_PSCI_FW=y
CONFIG_ARM_PSCI_CPUIDLE is not set
/sys/devices/system/cpu/online = 0-3        (4 × Cortex-A53)
/proc/kallsyms: smp_send_stop = T           (可解析)
```

CPU 上电 / 关机 / 重启全部经 `SMC` 进入 TEE；TEE 在交接后仍然存活。

## 8. 复现命令（只读）

```sh
# 分区与 cmdline
cat /proc/mtd; cat /proc/cmdline

# U-Boot env（只读）
nvram show

# CRC 校验（本地）
dd if=/dev/mtd13ro bs=64k > appsblenv.bin
python3 -c "import binascii;d=open('appsblenv.bin','rb').read();print(hex(binascii.crc32(d[4:0x10000])&0xffffffff), d[:4].hex())"

# U-Boot 本体
dd if=/dev/mtd14ro bs=64k > appsbl.bin

# 内核镜像
dd if=/dev/ubi0_0 bs=64k > kernel.bin

# 设备树
dd if=/sys/firmware/fdt bs=64k > fdt.dtb
```

反汇编要点：APPSBL 为 32-bit ARM，向量表 ARM 模式、主体 Thumb2。命令表 `cmd_tbl_t` 每项 20 字节，可据此枚举全部命令与 handler 地址。
