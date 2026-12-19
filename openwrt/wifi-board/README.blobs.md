# RD08 (BE6500 Pro) 原厂 BDF blob

从原厂 5.4.213 运行态只读取出（`cat /lib/firmware/...`），未改设备。

| 文件 | 来源 | board-id | size | sha256 |
|---|---|---|---|---|
| `board-xiaomi_be6500-pro.ipq5332` | `/lib/firmware/IPQ5332/WIFI_FW/bdwlan.b12` | 0x12 (18)，内置 IPQ5332 WCSS | 63,488 B | `484f92688519cc82ffcee66845f361b05f848e8f20e5894b1a0d859cf3aee0f6` |
| `board-xiaomi_be6500-pro.qcn9274` | `/lib/firmware/IPQ5332/WIFI_FW/qcn9224/bdwlan.b0002` | 0x02 (2)，QCN9224（ath12k 按 QCN9274 hw2.0 对待） | 100,352 B | `4b4357673935bc751af708e98d0e2daf727c01404a172571c571eeb79fd277fc` |

md5：

```
b03e685c8e7a89cea8af86724be5b082  board-xiaomi_be6500-pro.ipq5332
11346ec01d6c4378e888c912f7b894fb  board-xiaomi_be6500-pro.qcn9274
```

两者都是**原始 bdwlan BDF**（无 `QCA-ATH12K-BOARD` 魔数），不能直接当 ath12k 的 `board-2.bin` 用；
`apply-rd08-port.sh` 会用 `openwrt/scripts/ath12k-board2.py` 封装（见 `README.md`）。

依据见 PR #1 的 `docs/WIFI_BRINGUP_EVIDENCE.md` §3：原厂用 `bdwlan.<boardid>` 独立文件，
内置射频 board_id=0x12、在用的 QCN9224 board_id=0x2（`wifi2@f00000`，`pcie1@18000000`，PERST GPIO47）。
