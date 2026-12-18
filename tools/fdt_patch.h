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
 * Read a property from /chosen for verification/inspection.
 * Returns 0 if found, -ENOENT if absent, negative errno on malformed FDT.
 */
int fdt_get_chosen_prop(const uint8_t *dtb, size_t len,
                        const char *prop_name,
                        const uint8_t **out_data, uint32_t *out_len);

#endif /* FDT_PATCH_H */
