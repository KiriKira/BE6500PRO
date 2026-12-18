# RD08 原厂 U-Boot 逆向记录（只读取证）

> 状态：**记录性质**。本文不改动本仓库既有方案与结论，仅归档一次独立的只读逆向结果，供后续 Review 与排查对照。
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

## 7. 对本仓库路线的含义

1. **「换 U-Boot / 刷未签名内核分区」彻底不可行**——不是难度问题，是熔丝问题。与本仓库 README 结论一致，此处提供二进制级证据。
2. **「内核签名锁死」成立，但锁的是 `bootmiwifi` 这条路径**。`bootm`/`bootelf` 存在且不验签；问题只在于如何让 U-Boot 执行它们。
3. **不拆机时唯一能改变 U-Boot 行为的入口是 `0:APPSBLENV`**（CRC32 无签名）。但该分区单份、无 A/B，写坏后只能靠官方修复工具兜底。本仓库选择完全不碰它，是正确的取舍。
4. 因此 **Stage-1 定制内核模块 + 内存热引导** 是当前唯一的软件路径——与熔丝状态兼容。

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
