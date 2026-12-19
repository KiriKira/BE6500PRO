# RD08 Pro ath12k board data (BDF) drop-in

`apply-rd08-port.sh` builds the `ipq-wifi-xiaomi_be6500-pro` package. The
*authoritative* board data for this device is the stock BDF, confirmed by
reverse engineering (see `docs/REVIEW_FIXES.md` §1; raw evidence in PR #1's
`docs/WIFI_BRINGUP_EVIDENCE.md`):

| radio | stock file | board-id | size | drop here as |
| --- | --- | --- | --- | --- |
| internal IPQ5332 WCSS | `/lib/firmware/IPQ5332/WIFI_FW/bdwlan.b12` | `0x12` (18) | 63,488 B | `board-xiaomi_be6500-pro.ipq5332` |
| QCN9224 (PCIe) | `/lib/firmware/IPQ5332/WIFI_FW/qcn9224/bdwlan.b0002` | `0x02` (2) | 100,352 B | `board-xiaomi_be6500-pro.qcn9274` |

(ath12k treats QCN9224 as QCN9274 hw2.0, hence the `.qcn9274` suffix.)

These are **raw bdwlan BDFs, not ath12k `board-2.bin` containers** (no
`QCA-ATH12K-BOARD` magic). ipq-wifi installs each src file as the radio's
`board-2.bin`, and ath12k rejects a raw BDF there ("invalid board magic"). So
the apply script wraps each one with `openwrt/scripts/ath12k-board2.py` into a
board-2.bin entry named exactly as ath12k looks it up:

| radio | board-2.bin entry | raw fallback |
| --- | --- | --- |
| IPQ5332 | `bus=ahb,qmi-chip-id=0,qmi-board-id=18` | `/lib/firmware/ath12k/IPQ5332/hw1.0/board.bin` |
| QCN9224 | `bus=pci,qmi-chip-id=0,qmi-board-id=2` | `/lib/firmware/ath12k/QCN9274/hw2.0/board.bin` |

(chip_id 0 is what the stock cnss driver reports; override with
`RD08_WIFI_CHIP_ID`.) The raw BDF is also installed as `board.bin`, which
ath12k loads (board API 1) if no board-2.bin entry matches. The build log
lists the gl-be6500 container's entry names next to ours for a cross-check.
A file that already carries the board-2.bin magic is copied as-is.
**This is the preferred, exact-calibration path.**

If they are absent, the apply script falls back to the `gl-be6500` board data
(same SoC ipq5322, same internal board-id 18). The internal radio is then
correct, but the QCN9224 falls back to `gl-be6500`'s board-id 21 / the ddwrt
`board-2.bin` reference entry, which is **not** RD08's own board-id 2
calibration — replace it with `bdwlan.b0002` as soon as it is available.

These two blobs are now committed in this directory (extracted read-only from
a stock 5.4.213 device, byte-verified against the stock BDFs — checksums and
provenance in `README.blobs.md`), so the exact-calibration path is the default
and the gl-be6500 fallback is only a safety net.
