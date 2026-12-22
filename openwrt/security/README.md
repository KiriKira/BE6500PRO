# 上游树尚未包含的安全修复

固件从 `VIKINGYFY/immortalwrt`（`owrt`）构建，根文件系统是 initramfs，在路由器上 `apk upgrade` 重启即失效，修复必须打进镜像。`security-fixes.py` 由 `apply-rd08-port.sh` 调用，补上该树还没有的修复；上游合入后对应条目自动跳过；复用旧源码目录时，之前加进去的补丁也会清理掉。

| 组件 | 做法 | 修复内容 |
|---|---|---|
| procd | 升到 2026-12-14 `e9c33eb` | hotplug 提权到 root（GHSA-prm4-4v9v-r56r、GHSA-mj72-jhc6-x82j） |
| iwinfo | 升到 2026-12-16 `fddb864` | Wi-Fi 扫描结果过多时 rpcd 栈溢出（GHSA-43f3-wqwg-9588） |
| ca-certificates | 升到 20261130 | 移除不再受信任的根证书 |
| dnsmasq 2.93 | 补丁 028–036（取自 openwrt main） | 内存越界读写、DNSSEC 校验绕过 |
| ustream-ssl | 补丁 020（上游 `56be6cb`） | 证书域名不匹配时仍发出请求和凭据（GHSA-w2jm-pvcf-5gwp） |
| hostapd | 补丁 999-rd08 | 伪造关联帧可踢掉另一频段上的已连接设备，PMF 也挡不住（openwrt `514ed9c`） |

ustream-ssl 不直接升版本，因为会和树里的 `010-drain-tls-records-…` 冲突。hostapd 不删树里的 `050-Fix-OpenWrt-13156.patch`，因为 `821-…` 依赖它；改为在最后追加补丁恢复上游行为，`050` 消失后该补丁会自动移除。

uhttpd RCE（GHSA-788h-w5m4-j5xv，`93b05e0`）等树里已有的修复不在此重复，只检查最低版本。

## 检查

```bash
python3 openwrt/security/security-fixes.py check <immortalwrt 目录>
python3 openwrt/security/security-fixes.py check-image <rootfs>/lib/apk/db/installed
```

版本带 `~提交号` 的条目，日期相同时还要求提交一致（同一天可能有多个提交，修复未必是第一个）。同日但提交不同、rc/test 预发布版、未展开的变量都直接报错，人工核对后再更新表格。

`apply` 之后会自动 `check`；CI 和 `build-local.sh` 编译完再跑 `check-image`。任何一项不满足都会让构建失败。`check-image` 只看版本号，dnsmasq、ustream-ssl、hostapd 的补丁不改版本号，由 `check` 负责。
