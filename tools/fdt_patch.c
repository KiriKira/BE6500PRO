#include "fdt_patch.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define FDT_MAGIC      0xd00dfeedU
#define FDT_BEGIN_NODE 1U
#define FDT_END_NODE   2U
#define FDT_PROP       3U
#define FDT_NOP        4U
#define FDT_END        9U

#define ALIGN4(x) (((x) + 3U) & ~3U)
#define ALIGN8(x) (((x) + 7U) & ~7U)

struct fdt_header {
	uint32_t magic;
	uint32_t totalsize;
	uint32_t off_dt_struct;
	uint32_t off_dt_strings;
	uint32_t off_mem_rsvmap;
	uint32_t version;
	uint32_t last_comp_version;
	uint32_t boot_cpuid_phys;
	uint32_t size_dt_strings;
	uint32_t size_dt_struct;
};

static uint32_t be32_load(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t be64_load(const uint8_t *p)
{
	return ((uint64_t)be32_load(p) << 32) | (uint64_t)be32_load(p + 4);
}

static void be32_store(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static void be64_store(uint8_t *p, uint64_t v)
{
	be32_store(p, (uint32_t)(v >> 32));
	be32_store(p + 4, (uint32_t)v);
}

struct dyn_buf {
	uint8_t *data;
	size_t len;
	size_t cap;
};

static int db_ensure(struct dyn_buf *b, size_t extra)
{
	size_t need = b->len + extra;
	size_t new_cap;
	uint8_t *nb;

	if (need < b->len)
		return -ENOMEM;
	if (need <= b->cap)
		return 0;
	new_cap = b->cap ? b->cap : 4096;
	while (new_cap < need)
		new_cap *= 2;
	nb = realloc(b->data, new_cap);
	if (!nb)
		return -ENOMEM;
	b->data = nb;
	b->cap = new_cap;
	return 0;
}

static int db_append(struct dyn_buf *b, const void *src, size_t n)
{
	if (db_ensure(b, n) != 0)
		return -ENOMEM;
	if (n > 0)
		memcpy(b->data + b->len, src, n);
	b->len += n;
	return 0;
}

static int db_append_u32(struct dyn_buf *b, uint32_t v)
{
	uint8_t tmp[4];
	be32_store(tmp, v);
	return db_append(b, tmp, 4);
}

static int db_append_zeros(struct dyn_buf *b, size_t n)
{
	if (db_ensure(b, n) != 0)
		return -ENOMEM;
	if (n > 0)
		memset(b->data + b->len, 0, n);
	b->len += n;
	return 0;
}

static int strings_find_or_add(struct dyn_buf *strs, const char *name, uint32_t *out_off)
{
	size_t pos = 0;
	size_t nlen = strlen(name) + 1;

	while (pos < strs->len) {
		size_t slen = strnlen((const char *)(strs->data + pos), strs->len - pos);
		if (pos + slen >= strs->len)
			break;
		if (strcmp((const char *)(strs->data + pos), name) == 0) {
			*out_off = (uint32_t)pos;
			return 0;
		}
		pos += slen + 1;
	}

	*out_off = (uint32_t)strs->len;
	return db_append(strs, name, nlen);
}

static int emit_prop(struct dyn_buf *st, struct dyn_buf *strs,
                     const char *name, const void *val, uint32_t vlen)
{
	uint32_t nameoff = 0;
	size_t pad = ALIGN4(vlen) - vlen;

	if (strings_find_or_add(strs, name, &nameoff) != 0)
		return -ENOMEM;
	if (db_append_u32(st, FDT_PROP) != 0)
		return -ENOMEM;
	if (db_append_u32(st, vlen) != 0)
		return -ENOMEM;
	if (db_append_u32(st, nameoff) != 0)
		return -ENOMEM;
	if (db_append(st, val, vlen) != 0)
		return -ENOMEM;
	if (pad > 0 && db_append_zeros(st, pad) != 0)
		return -ENOMEM;
	return 0;
}

static int emit_chosen_props(struct dyn_buf *st, struct dyn_buf *strs,
                             const char *bootargs,
                             uint64_t initrd_start, uint64_t initrd_end)
{
	if (bootargs) {
		if (emit_prop(st, strs, "bootargs", bootargs, (uint32_t)(strlen(bootargs) + 1)) != 0)
			return -ENOMEM;
	}
	if (initrd_end > initrd_start) {
		uint8_t u64be[8];
		be64_store(u64be, initrd_start);
		if (emit_prop(st, strs, "linux,initrd-start", u64be, 8) != 0)
			return -ENOMEM;
		be64_store(u64be, initrd_end);
		if (emit_prop(st, strs, "linux,initrd-end", u64be, 8) != 0)
			return -ENOMEM;
	}
	return 0;
}

static int parse_fdt_header(const uint8_t *dtb, size_t len, struct fdt_header *hdr)
{
	if (!dtb || len < sizeof(*hdr))
		return -EINVAL;
	hdr->magic = be32_load(dtb + 0);
	hdr->totalsize = be32_load(dtb + 4);
	hdr->off_dt_struct = be32_load(dtb + 8);
	hdr->off_dt_strings = be32_load(dtb + 12);
	hdr->off_mem_rsvmap = be32_load(dtb + 16);
	hdr->version = be32_load(dtb + 20);
	hdr->last_comp_version = be32_load(dtb + 24);
	hdr->boot_cpuid_phys = be32_load(dtb + 28);
	hdr->size_dt_strings = be32_load(dtb + 32);
	hdr->size_dt_struct = be32_load(dtb + 36);

	if (hdr->magic != FDT_MAGIC || hdr->totalsize > len || hdr->version < 16)
		return -EINVAL;
	if (hdr->off_dt_struct > hdr->totalsize || hdr->size_dt_struct > hdr->totalsize - hdr->off_dt_struct)
		return -EINVAL;
	if (hdr->off_dt_strings > hdr->totalsize || hdr->size_dt_strings > hdr->totalsize - hdr->off_dt_strings)
		return -EINVAL;
	if (hdr->off_mem_rsvmap > hdr->totalsize)
		return -EINVAL;
	return 0;
}

static int is_chosen_name(const char *name)
{
	return strcmp(name, "chosen") == 0 || strncmp(name, "chosen@", 7) == 0;
}

int fdt_patch_chosen(const uint8_t *in_dtb, size_t in_len,
                     const char *bootargs,
                     uint64_t initrd_start, uint64_t initrd_end,
                     uint8_t **out_dtb, size_t *out_len)
{
	struct fdt_header hdr;
	struct dyn_buf st = {0}, strs = {0}, rsv = {0}, out = {0};
	size_t pos, st_end, rsv_pos;
	int depth = 0;
	int in_chosen = 0;
	int saw_chosen = 0;
	int seen_end = 0;
	int rc = -EINVAL;

	if (!out_dtb || !out_len)
		return -EINVAL;
	*out_dtb = NULL;
	*out_len = 0;

	if (parse_fdt_header(in_dtb, in_len, &hdr) != 0)
		return -EINVAL;

	/* Copy existing strings table */
	if (db_append(&strs, in_dtb + hdr.off_dt_strings, hdr.size_dt_strings) != 0)
		goto fail;
	/* Ensure strings table ends with NUL if non-empty */
	if (strs.len > 0 && strs.data[strs.len - 1] != '\0') {
		if (db_append_zeros(&strs, 1) != 0)
			goto fail;
	}

	/* Copy mem_rsvmap entries up to (0, 0) terminator */
	rsv_pos = hdr.off_mem_rsvmap;
	while (rsv_pos + 16 <= hdr.totalsize) {
		uint64_t addr = be64_load(in_dtb + rsv_pos);
		uint64_t size = be64_load(in_dtb + rsv_pos + 8);
		if (db_append(&rsv, in_dtb + rsv_pos, 16) != 0)
			goto fail;
		rsv_pos += 16;
		if (addr == 0 && size == 0)
			break;
	}
	if (rsv.len == 0 && db_append_zeros(&rsv, 16) != 0)
		goto fail;

	pos = hdr.off_dt_struct;
	st_end = hdr.off_dt_struct + hdr.size_dt_struct;

	while (pos + 4 <= st_end) {
		uint32_t tok = be32_load(in_dtb + pos);
		pos += 4;

		if (tok == FDT_BEGIN_NODE) {
			const char *name = (const char *)(in_dtb + pos);
			size_t nlen = strnlen(name, st_end - pos);
			size_t aligned;
			if (pos + nlen >= st_end)
				goto fail;
			aligned = ALIGN4(nlen + 1);
			if (pos + aligned > st_end)
				goto fail;

			if (depth == 1 && is_chosen_name(name)) {
				in_chosen = 1;
				saw_chosen = 1;
			}
			if (db_append_u32(&st, FDT_BEGIN_NODE) != 0 ||
			    db_append(&st, in_dtb + pos, aligned) != 0)
				goto fail;
			pos += aligned;
			depth++;
		} else if (tok == FDT_END_NODE) {
			if (depth <= 0)
				goto fail;
			depth--;
			if (in_chosen && depth == 1) {
				if (emit_chosen_props(&st, &strs, bootargs, initrd_start, initrd_end) != 0)
					goto fail;
				in_chosen = 0;
			} else if (!saw_chosen && depth == 0) {
				const char chosen_hdr[8] = { 'c', 'h', 'o', 's', 'e', 'n', 0, 0 };
				if (db_append_u32(&st, FDT_BEGIN_NODE) != 0 ||
				    db_append(&st, chosen_hdr, sizeof(chosen_hdr)) != 0 ||
				    emit_chosen_props(&st, &strs, bootargs, initrd_start, initrd_end) != 0 ||
				    db_append_u32(&st, FDT_END_NODE) != 0)
					goto fail;
				saw_chosen = 1;
			}
			if (db_append_u32(&st, FDT_END_NODE) != 0)
				goto fail;
		} else if (tok == FDT_PROP) {
			uint32_t plen, nameoff, aligned;
			const char *pname;
			if (pos + 8 > st_end)
				goto fail;
			plen = be32_load(in_dtb + pos);
			nameoff = be32_load(in_dtb + pos + 4);
			pos += 8;
			aligned = ALIGN4(plen);
			if (aligned > st_end - pos || nameoff >= hdr.size_dt_strings)
				goto fail;
			pname = (const char *)(in_dtb + hdr.off_dt_strings + nameoff);

			if (in_chosen &&
			    ((bootargs && strcmp(pname, "bootargs") == 0) ||
			     (initrd_end > initrd_start &&
			      (strcmp(pname, "linux,initrd-start") == 0 ||
			       strcmp(pname, "linux,initrd-end") == 0)))) {
				/* Skip old value; replaced before FDT_END_NODE */
			} else {
				uint32_t new_nameoff = 0;
				if (strings_find_or_add(&strs, pname, &new_nameoff) != 0)
					goto fail;
				if (db_append_u32(&st, FDT_PROP) != 0 ||
				    db_append_u32(&st, plen) != 0 ||
				    db_append_u32(&st, new_nameoff) != 0 ||
				    db_append(&st, in_dtb + pos, aligned) != 0)
					goto fail;
			}
			pos += aligned;
		} else if (tok == FDT_NOP) {
			continue;
		} else if (tok == FDT_END) {
			if (db_append_u32(&st, FDT_END) != 0)
				goto fail;
			seen_end = 1;
			break;
		} else {
			goto fail;
		}
	}

	if (!seen_end || depth != 0)
		goto fail;

	{
		size_t off_rsv = 40;
		size_t off_struct = off_rsv + rsv.len;
		size_t off_strings = off_struct + st.len;
		size_t total = ALIGN8(off_strings + strs.len);
		uint8_t hdr_bytes[40];

		memset(hdr_bytes, 0, sizeof(hdr_bytes));
		be32_store(hdr_bytes + 0, FDT_MAGIC);
		be32_store(hdr_bytes + 4, (uint32_t)total);
		be32_store(hdr_bytes + 8, (uint32_t)off_struct);
		be32_store(hdr_bytes + 12, (uint32_t)off_strings);
		be32_store(hdr_bytes + 16, (uint32_t)off_rsv);
		be32_store(hdr_bytes + 20, 17U);
		be32_store(hdr_bytes + 24, 16U);
		be32_store(hdr_bytes + 28, hdr.boot_cpuid_phys);
		be32_store(hdr_bytes + 32, (uint32_t)strs.len);
		be32_store(hdr_bytes + 36, (uint32_t)st.len);

		if (db_append(&out, hdr_bytes, sizeof(hdr_bytes)) != 0 ||
		    db_append(&out, rsv.data, rsv.len) != 0 ||
		    db_append(&out, st.data, st.len) != 0 ||
		    db_append(&out, strs.data, strs.len) != 0 ||
		    db_append_zeros(&out, total - (off_strings + strs.len)) != 0) {
			rc = -ENOMEM;
			goto fail;
		}
		*out_dtb = out.data;
		*out_len = out.len;
		out.data = NULL;
		rc = 0;
	}

fail:
	free(st.data);
	free(strs.data);
	free(rsv.data);
	free(out.data);
	return rc;
}

int fdt_get_chosen_prop(const uint8_t *dtb, size_t len,
                        const char *prop_name,
                        const uint8_t **out_data, uint32_t *out_len)
{
	struct fdt_header hdr;
	size_t pos, st_end;
	int depth = 0, in_chosen = 0;

	if (parse_fdt_header(dtb, len, &hdr) != 0)
		return -EINVAL;

	pos = hdr.off_dt_struct;
	st_end = hdr.off_dt_struct + hdr.size_dt_struct;
	while (pos + 4 <= st_end) {
		uint32_t tok = be32_load(dtb + pos);
		pos += 4;
		if (tok == FDT_BEGIN_NODE) {
			const char *name = (const char *)(dtb + pos);
			size_t nlen = strnlen(name, st_end - pos);
			size_t aligned;
			if (pos + nlen >= st_end)
				return -EINVAL;
			aligned = ALIGN4(nlen + 1);
			if (pos + aligned > st_end)
				return -EINVAL;
			if (depth == 1 && is_chosen_name(name))
				in_chosen = 1;
			pos += aligned;
			depth++;
		} else if (tok == FDT_END_NODE) {
			if (depth <= 0)
				return -EINVAL;
			depth--;
			if (in_chosen && depth == 1)
				in_chosen = 0;
		} else if (tok == FDT_PROP) {
			uint32_t plen, nameoff, aligned;
			const char *pname;
			if (pos + 8 > st_end)
				return -EINVAL;
			plen = be32_load(dtb + pos);
			nameoff = be32_load(dtb + pos + 4);
			pos += 8;
			aligned = ALIGN4(plen);
			if (aligned > st_end - pos || nameoff >= hdr.size_dt_strings)
				return -EINVAL;
			pname = (const char *)(dtb + hdr.off_dt_strings + nameoff);
			if (in_chosen && strcmp(pname, prop_name) == 0) {
				if (out_data) *out_data = dtb + pos;
				if (out_len) *out_len = plen;
				return 0;
			}
			pos += aligned;
		} else if (tok == FDT_NOP) {
			continue;
		} else if (tok == FDT_END) {
			break;
		} else {
			return -EINVAL;
		}
	}
	return -ENOENT;
}
