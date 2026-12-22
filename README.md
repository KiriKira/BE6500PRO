# rd08-kexec-openwrt

小米路由器 **BE6500 Pro (`RD08`)** 的**零刷机改分区、失败自动回退原厂** Linux 6.18 OpenWrt / ImmortalWrt `kexec` 二段热引导方案，专为启用现代 **eBPF / BTF / CO-RE（`dae`、`sing-box` eBPF）** 与隔离的 **`nftables`（`firewall4`）** 环境设计。

> 当前状态：Linux 6.18 构建包（CI Run `#50277994993`）与加固版 Stage-1 工具链已部署至路由器 `/data/other/openwrt-boot/`，实机零停机 `preflight`（5/5）与本机 `make test`（8/8）全部通过；目前路由器保持在干净的原厂 `5.4.213` 稳态，待代码 Review 后再进行下一次带 30 秒 KPSS 硬件看门狗联锁的 `boot-once` 测试。
>
> 代码审阅入口（含硬件取证、踩坑复盘与 7 个高风险 Review 检查项）：[docs/TECHNICAL_REVIEW.md](docs/TECHNICAL_REVIEW.md)。

## 为什么需要这套方案

小米 BE6500 Pro (`RD08`) 实机取证结果：
1. **硬件 Secure Boot 熔丝已烧断**：`/proc/xiaoqiang/secboot_enable = 1`，`0:SBL1`、`0:APPSBL`、`kernel` 均由 `GENERAL MIWIFI ROOT CA` 签名校验。**绝不能刷第三方不死 U-Boot 或未签名内核分区，否则直接变砖。**
2. **原厂 Linux `5.4.213` eBPF 严重残缺**：虽开启 `CONFIG_BPF_SYSCALL`，但缺少 `5.17+` 所需的 helper、`CONFIG_DEBUG_INFO_BTF`（`/sys/kernel/btf/vmlinux`）、`CONFIG_CGROUP_BPF`、`CONFIG_NET_CLS_BPF` / `clsact`、`CONFIG_KPROBES` 与现代 `nftables/firewall4` 全套运行时环境。
3. **信任链断口**：原厂 `5.4.213` 开启了 `CONFIG_MODULES=y` 且关闭了 `CONFIG_MODULE_SIG` 和 `CONFIG_MODVERSIONS`。因此可将原厂系统视为“永不变砖的 Stage-1 Bootloader”，开机后在内存中热引导全新的 **ImmortalWrt Linux 6.18**。

## 目录结构

```text
rd08-kexec-openwrt/
├── include/rd08_kexec_uapi.h           # 内核态与用户态共享 UAPI 及 RD08 安全物理内存边界
├── kmod/
│   ├── mi54_mod_abi.h                  # 精确匹配实机 5.4.213 的 freestanding .ko ABI (含 SW_TTBR0_PAN 与 AT S1E1R)
│   ├── abi_test.c                      # Phase-2 零风险只读探测模块 (EL1/TCR/MAIR/SW_PAN/syms)
│   ├── arm64_trampoline.S              # 关 MMU/缓存 -> 物理页搬运 -> ic iallu -> 跳转新内核
│   ├── rd08_kexec.c                    # /dev/rd08_kexec 驱动 (AT S1E1R + 2MB idmap + KPSS WDT 硬联锁 + READ_DIAG)
│   └── Makefile
├── tools/
│   ├── fdt_patch.{c,h}                 # FDT /chosen (bootargs + initrd) 二进制补丁器
│   ├── rd08-kexec-load.c               # ARM64 Image 校验 + /proc/iomem 安全检查 + 加载器
│   ├── ramoops-dump.c                  # 读取模块自有黑匣子页 (--addr) / 0x7e000000 ramoops / 0x7e100000 回退 (支持 READ_DIAG)
│   └── Makefile
├── docs/
│   ├── ARCHITECTURE.md                 # 分区隔离、内存布局与四层防变砖机制说明
│   └── TECHNICAL_REVIEW.md             # 工程技术综述、实机取证与 Code Review 检查清单
├── scripts/
│   ├── setup-toolchain.sh              # 下载/校验 Bootlin aarch64-musl 独立交叉工具链
│   ├── seed-stock-config.sh            # 提取原厂 Wi-Fi / PPPoE / root 哈希到隔离 6.18 overlay (0600 仅存路由器本地)
│   └── kexec-safe-boot.sh              # BusyBox ash 总控脚本 (status/test-abi/test-persist/kmod-dry-run/dry-run/wdt-canary/boot-once/auto-boot/dump-log)
├── openwrt/
│   ├── dts/ipq5322-xiaomi-be6500-pro.dts # 1GB RAM + ramoops@7e000000 + GPIO39/37 LED + QCA8386 + ath12k
│   ├── config/rd08-ebpf.config         # Linux 6.18 BTF/eBPF/CO-RE + firewall4(nftables) + bpftool/tc-bpf (代理程序由 mi-singbox 等独立投放)
│   ├── files/                          # 隔离挂载 /mnt/other_vol/openwrt/、健康检查清锁、回退命令
│   ├── security/                       # 上游树尚未包含的安全修复 + 版本检查（缺修复则构建失败）
│   └── scripts/
│       ├── apply-rd08-port.sh          # 将 RD08 移植打入 VIKINGYFY/immortalwrt (owrt 分支)
│       └── build-local.sh              # 完整主机本地构建 OpenWrt 6.18 bundle
├── .github/workflows/build-rd08-6.18.yml # GitHub Actions 一键产出 rd08-openwrt-6.18-bundle.tar.gz
├── host/rd08-bringup.py                # 宿主机一键拉包 / 安全 staging / 预检 / 启动与取证工具
└── tests/                              # 本地主机单测与 .ko ELF64 ABI 校验脚本
```

## 快速构建与本地测试

```bash
# 1. 准备交叉工具链（首次运行）
./scripts/setup-toolchain.sh

# 2. 编译 5.4.213 内核模块与静态 aarch64 用户态工具 -> dist/
make all

# 3. 运行全套本地 ABI 校验、ELF 检查、C/Python 单测及脚本语法检查
make test
```

## 构建 Linux 6.18 内核与 rootfs（二选一）

* **方式 A（推荐）：GitHub Actions 云端编译（已对接 `KiriKira/BE6500PRO`）**  
  推送到 `main` 后自动触发（也可手动触发）`.github/workflows/build-rd08-6.18.yml`，产出 Artifact `rd08-openwrt-6.18-bundle`（压缩包内含 `abi_test.ko`、`rd08_kexec.ko`、`rd08-kexec-load`、`ramoops-dump`、`kexec-safe-boot.sh`、`seed-stock-config.sh`、`Image.gz`、`rd08.dtb` 与 `.config`）。
* **方式 B：具备完整 OpenWrt 编译依赖的本地 Linux 主机**  
  安装 `build-essential flex bison gawk unzip rsync device-tree-compiler dwarves libelf-dev libssl-dev libncurses-dev zlib1g-dev zstd swig python3-pyelftools` 后运行 `./openwrt/scripts/build-local.sh`。

## 强制断电恢复与防脚本 Bug 保障

* **Phase 1–3（手动试飞期，未启用 `auto-boot`）**：**随时直接拔电重插，100% 回到原厂 MiWiFi。** `kexec-safe-boot.sh boot-once` 先完成全部只读预检（`Image` 头校验、DTB 补丁、`--dry-run` 物理内存边界检查、`insmod` 与 `/dev/rd08_kexec` 就绪）才会停原厂服务；停网前先刷新 `procd` KPSS 看门狗为 `30s`（硬件上限 `32s`）并挂上 `EXIT -> sync; reboot -f` 兜底，随后在 `rd08_kexec.ko` 内核态于 `device_shutdown()` **之前**执行 KPSS 硬件 WDT MMIO 重写与回读硬联锁（失败直接报错退出，绝不静默冒险），并于 `syscore_shutdown()` **之后**无条件重激活。哪怕驱动卸载卡死或早期 6.18 引导挂起，最多 30 秒内也会自动硬件复位回原厂。
* **Phase 4（启用 `auto-boot` 自启期）**：
  * **6.18 内核自身启动/网卡崩溃**：不喂狗 30 秒自动回原厂；原厂检测到上次未清除的 `kexec_trial` 锁文件，立刻写入 `auto_boot_disabled` 并永久停留在原厂 MiWiFi。
  * **6.18 成功清锁后误操作断网/死循环**：**两次断电即可必回原厂**（拔电 -> 通电等待橙灯慢闪约 20 秒窗口 -> 再拔电 -> 通电后因 `kexec_trial` 已落盘且未清除，直接触发回退锁死原厂）；或在橙灯慢闪的 20 秒窗口内 **按住机身物理 `Mesh` 键（GPIO 16，不影响任何原厂配置）** 立即中止当次引导并锁定原厂。

详细硬件内存地图、隔离架构、安全回退机制与 Code Review 清单见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) 与 [docs/TECHNICAL_REVIEW.md](docs/TECHNICAL_REVIEW.md)。

## 宿主机上机编排工具（准备就绪后使用）

```bash
# 1. 下载最新 CI 构建产物到 build/bundle/
./host/rd08-bringup.py fetch

# 2. 安全推送 8 个文件到路由器 /data/other/openwrt-boot/（零触碰引导区与原厂配置）
./host/rd08-bringup.py --password <ssh_pw> stage

# 3. (可选，路由器本机执行) 从原厂配置隔离迁移 Wi-Fi/PPPoE/root 口令到 6.18 overlay (0600 仅存路由器本地)
#    sh /data/other/openwrt-boot/seed-stock-config.sh

# 4. 零断网执行全部只读预检 (status / test-abi / dry-run / test-persist / kmod-dry-run)
./host/rd08-bringup.py --password <ssh_pw> preflight

# 5. 首次 boot-once 之前必做：WDT 咬复位自检（会重启路由器一次）。
#    验证"原厂关中断挂死 + 无人喂狗"时 KPSS WDT 能复位回原厂，而不是落进高通 download 模式。
#    原厂 5.4 读不到硬件复位原因，所以结果最多是 INCONCLUSIVE，按退出码判断：
#      2：武装 WDT 后暖复位回原厂，黑匣子页也保留了。这是能拿到的最好结果。
#      4：路由器回来了但黑匣子页没保留，无法排除冷重启；期间没人动过电源的话，复位大概率来自 WDT，
#         但 boot-once 失败后 dump-log 多半读不到 trace。
#      1（FAIL，没咬）或路由器不回来（需要断电重启）：不要 boot-once。
#    详见 docs/REVIEW_FIXES.md §7.3 与 §11.2
./host/rd08-bringup.py --password <ssh_pw> wdt-canary

# 6. 单次跳转试飞 6.18 并自动轮询验收（若回退 5.4 则自动拉回 4 层排障日志）
#    6.18 的 dropbear 主机密钥与原厂不同，第一次登录 6.18 要加 --accept-new-host-key
./host/rd08-bringup.py --password <ssh_pw> --accept-new-host-key boot-once
```

SSH 主机密钥：第一次连接某个地址时记录其密钥（TOFU，默认存在 `~/.config/rd08-bringup/known_hosts`）。之后该地址出现未记录的密钥会拒绝连接，`boot-once` 返回 3。这时先在串口或控制台上核对指纹（`dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key`），确认无误再加 `--accept-new-host-key`，或用 `--host-key SHA256:…` 钉死指纹。详见 docs/REVIEW_FIXES.md §8.2。
