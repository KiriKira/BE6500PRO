#include "fdt_patch.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void be32_put(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static uint32_t be32_get(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t be64_get(const uint8_t *p)
{
	return ((uint64_t)be32_get(p) << 32) | (uint64_t)be32_get(p + 4);
}

/* Construct a valid minimal FDT (optionally with an existing /chosen node) */
static size_t build_test_fdt(uint8_t *buf, int with_chosen)
{
	uint8_t st[256];
	size_t sp = 0;
	const char strs[] = "model\0bootargs\0";
	size_t off_rsv = 40;
	size_t off_struct = off_rsv + 16;
	size_t off_strings;
	size_t total;

	/* FDT_BEGIN_NODE "" */
	be32_put(st + sp, 1); sp += 4;
	memset(st + sp, 0, 4); sp += 4;
	/* FDT_PROP model="RD08" */
	be32_put(st + sp, 3); sp += 4;
	be32_put(st + sp, 5); sp += 4;
	be32_put(st + sp, 0); sp += 4; /* "model" */
	memcpy(st + sp, "RD08\0\0\0\0", 8); sp += 8;

	if (with_chosen) {
		be32_put(st + sp, 1); sp += 4;
		memcpy(st + sp, "chosen\0\0", 8); sp += 8;
		be32_put(st + sp, 3); sp += 4;
		be32_put(st + sp, 4); sp += 4;
		be32_put(st + sp, 6); sp += 4; /* "bootargs" */
		memcpy(st + sp, "old\0", 4); sp += 4;
		be32_put(st + sp, 2); sp += 4;
	}

	/* FDT_END_NODE "", FDT_END */
	be32_put(st + sp, 2); sp += 4;
	be32_put(st + sp, 9); sp += 4;

	off_strings = off_struct + sp;
	total = (off_strings + sizeof(strs) + 7) & ~7U;

	memset(buf, 0, total);
	be32_put(buf + 0, 0xd00dfeedU);
	be32_put(buf + 4, (uint32_t)total);
	be32_put(buf + 8, (uint32_t)off_struct);
	be32_put(buf + 12, (uint32_t)off_strings);
	be32_put(buf + 16, (uint32_t)off_rsv);
	be32_put(buf + 20, 17);
	be32_put(buf + 24, 16);
	be32_put(buf + 32, sizeof(strs));
	be32_put(buf + 36, (uint32_t)sp);
	memcpy(buf + off_struct, st, sp);
	memcpy(buf + off_strings, strs, sizeof(strs));
	return total;
}

static void check_patch(int with_chosen)
{
	uint8_t raw[512];
	size_t raw_len = build_test_fdt(raw, with_chosen);
	uint8_t *out = NULL;
	size_t out_len = 0;
	const uint8_t *val = NULL;
	uint32_t vlen = 0;
	const char *cmd = "console=ttyMSM0,115200n8 rd08_isolated=1";

	assert(fdt_patch_chosen(raw, raw_len, cmd, 0x5c200000ULL, 0x5ca00000ULL, &out, &out_len) == 0);
	assert(out != NULL && out_len >= 40);
	assert(be32_get(out) == 0xd00dfeedU);
	assert(be32_get(out + 4) == out_len);

	assert(fdt_get_chosen_prop(out, out_len, "bootargs", &val, &vlen) == 0);
	assert(vlen == strlen(cmd) + 1);
	assert(strcmp((const char *)val, cmd) == 0);

	assert(fdt_get_chosen_prop(out, out_len, "linux,initrd-start", &val, &vlen) == 0);
	assert(vlen == 8);
	assert(be64_get(val) == 0x5c200000ULL);

	assert(fdt_get_chosen_prop(out, out_len, "linux,initrd-end", &val, &vlen) == 0);
	assert(vlen == 8);
	assert(be64_get(val) == 0x5ca00000ULL);

	free(out);

	/* Also test fdt_patch_chosen_ex appending an extra /memreserve/ entry */
	out = NULL;
	out_len = 0;
	assert(fdt_patch_chosen_ex(raw, raw_len, cmd, 0, 0, 0x56400000ULL, 0x1000ULL, &out, &out_len) == 0);
	{
		uint64_t rs[8], rsz[8];
		uint32_t rfl[8];
		size_t nr = 0;
		assert(fdt_collect_reserved_ex(out, out_len, rs, rsz, rfl, 8, &nr) == 0);
		assert(nr == 1 && rs[0] == 0x56400000ULL && rsz[0] == 0x1000ULL);
		assert((rfl[0] & FDT_RSV_MEMRESERVE) != 0 && (rfl[0] & FDT_RSV_NO_MAP) == 0);
	}
	free(out);
}

int main(void)
{
	uint8_t bad[16] = {0};
	uint8_t *out = NULL;
	size_t out_len = 0;

	check_patch(0);
	check_patch(1);
	assert(fdt_patch_chosen(bad, sizeof(bad), "x", 0, 0, &out, &out_len) < 0);
	printf("test_fdt_patch: ALL PASSED\n");
	return 0;
}
