# RD08 Pro ath12k board data (BDF) drop-in

`apply-rd08-port.sh` builds the `ipq-wifi-xiaomi_be6500-pro` package. The
*authoritative* board data for this device is the stock BDF, confirmed by
reverse engineering (see `docs/WIFI_BRINGUP_EVIDENCE.md` /
`docs/REVIEW_FIXES.md` §1):

| radio | stock file | board-id | size | drop here as |
| --- | --- | --- | --- | --- |
| internal IPQ5332 WCSS | `/lib/firmware/IPQ5332/WIFI_FW/bdwlan.b12` | `0x12` (18) | 63,488 B | `board-xiaomi_be6500-pro.ipq5332` |
| QCN9224 (PCIe) | `/lib/firmware/IPQ5332/WIFI_FW/qcn9224/bdwlan.b0002` | `0x02` (2) | 100,352 B | `board-xiaomi_be6500-pro.qcn9274` |

(ath12k treats QCN9224 as QCN9274 hw2.0, hence the `.qcn9274` suffix.)

If these two files are present here, the apply script copies them verbatim
into the ipq-wifi package. **This is the preferred, exact-calibration path.**

If they are absent, the apply script falls back to the `gl-be6500` board data
(same SoC ipq5322, same internal board-id 18). The internal radio is then
correct, but the QCN9224 falls back to `gl-be6500`'s board-id 21 / the ddwrt
`board-2.bin` reference entry, which is **not** RD08's own board-id 2
calibration — replace it with `bdwlan.b0002` as soon as it is available.

These two blobs are now committed in this directory (extracted read-only from
a stock 5.4.213 device, byte-verified against the stock BDFs — checksums and
provenance in `README.blobs.md`), so the exact-calibration path is the default
and the gl-be6500 fallback is only a safety net.
