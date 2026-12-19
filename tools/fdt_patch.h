#ifndef FDT_PATCH_H
#define FDT_PATCH_H

#include <stddef.h>
#include <stdint.h>

/*
 * Patch /chosen inside a Flattened Device Tree (FDT) blob:
 *   - If bootargs != NULL, sets/replaces /chosen/bootargs
 *   - If initrd_end > initrd_start, sets/replaces 64-bit BE
 *     /chosen/linux,initrd-start and /chosen/linux,initrd-end
 *   - Creates /chosen if missing
 *
 * Caller must free(*out_dtb). Returns 0 on success, negative errno on error.
 */
int fdt_patch_chosen(const uint8_t *in_dtb, size_t in_len,
                     const char *bootargs,
                     uint64_t initrd_start, uint64_t initrd_end,
                     uint8_t **out_dtb, size_t *out_len);

/*
 * Like fdt_patch_chosen(), and if extra_rsv_size > 0 also appends
 * (extra_rsv_addr, extra_rsv_size) to the FDT /memreserve/ map (e.g. to
 * protect a dynamically allocated Stage-1 flight-recorder page from Stage-2).
 */
int fdt_patch_chosen_ex(const uint8_t *in_dtb, size_t in_len,
                        const char *bootargs,
                        uint64_t initrd_start, uint64_t initrd_end,
                        uint64_t extra_rsv_addr, uint64_t extra_rsv_size,
                        uint8_t **out_dtb, size_t *out_len);

/*
 * Read a property from /chosen for verification/inspection.
 * Returns 0 if found, -ENOENT if absent, negative errno on malformed FDT.
 */
int fdt_get_chosen_prop(const uint8_t *dtb, size_t len,
                        const char *prop_name,
                        const uint8_t **out_data, uint32_t *out_len);

/* Reserved-region attribute flags returned by fdt_collect_reserved_ex(). */
#define FDT_RSV_NO_MAP      (1U << 0)
#define FDT_RSV_REUSABLE    (1U << 1)
#define FDT_RSV_MEMRESERVE  (1U << 2)

/*
 * Collect reserved physical regions from an FDT: the /memreserve map plus the
 * reg entries of every enabled direct child of /reserved-memory, along with
 * per-region attribute flags (FDT_RSV_*). flags may be NULL.
 * Returns 0 on success, -ENOSPC if more than max regions exist, or negative
 * errno if the header is malformed.
 */
int fdt_collect_reserved_ex(const uint8_t *dtb, size_t len,
                            uint64_t *starts, uint64_t *sizes, uint32_t *flags,
                            size_t max, size_t *out_n);

int fdt_collect_reserved(const uint8_t *dtb, size_t len,
                         uint64_t *starts, uint64_t *sizes, size_t max, size_t *out_n);

#endif /* FDT_PATCH_H */
