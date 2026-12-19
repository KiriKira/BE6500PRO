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

/*
 * Collect every reserved physical region in the blob: both the /memreserve
 * header map and the reg entries of the direct children of /reserved-memory.
 * Used by the loader to verify the stage-2 DTB still protects the stock
 * firmware/TZ carveouts. Best-effort: on any structural oddity it returns
 * what it has gathered so far (never over-reports coverage).
 */
int fdt_collect_reserved_ex(const uint8_t *dtb, size_t len,
                            uint64_t *starts, uint64_t *sizes, uint32_t *flags,
                            size_t max, size_t *out_n)
{
	struct fdt_header hdr;
	size_t n = 0, pos, end;
	int depth = 0;
	int in_rsvmem_at = -1;      /* depth at which the /reserved-memory node sits, else -1 */
	uint32_t rm_addr_cells = 2, rm_size_cells = 2; /* reserved-memory defaults */
	size_t child_first = 0;     /* first starts[] slot used by the current child */
	int child_disabled = 0;     /* current child has status != "okay"/"ok" */
	uint32_t child_flags = 0;   /* FDT_RSV_* attributes collected on current child */
	int overflow = 0;
	int rc;

	if (out_n)
		*out_n = 0;
	rc = parse_fdt_header(dtb, len, &hdr);
	if (rc != 0)
		return rc;

	/* 1) /memreserve map: (be64 address, be64 size) pairs, terminated by 0,0. */
	pos = hdr.off_mem_rsvmap;
	while (pos + 16 <= len) {
		uint64_t a = be64_load(dtb + pos);
		uint64_t s = be64_load(dtb + pos + 8);
		pos += 16;
		if (a == 0 && s == 0)
			break;
		if (s == 0)
			continue;
		if (n < max) {
			starts[n] = a;
			sizes[n] = s;
			if (flags)
				flags[n] = FDT_RSV_MEMRESERVE;
			n++;
		} else {
			overflow = 1;
		}
	}

	/* 2) Walk the structure block, capturing reg & attrs of /reserved-memory children. */
	pos = hdr.off_dt_struct;
	end = hdr.off_dt_struct + hdr.size_dt_struct;
	while (pos + 4 <= end) {
		uint32_t tok = be32_load(dtb + pos);
		pos += 4;

		if (tok == FDT_BEGIN_NODE) {
			const char *name = (const char *)(dtb + pos);
			size_t nlen = strnlen(name, end - pos);
			depth++;
			/* reserved-memory node is at depth 2 (/ -> reserved-memory). */
			if (in_rsvmem_at < 0 && depth == 2 &&
			    (strcmp(name, "reserved-memory") == 0 ||
			     strncmp(name, "reserved-memory@", 16) == 0))
				in_rsvmem_at = depth;
			if (in_rsvmem_at >= 0 && depth == in_rsvmem_at + 1) {
				child_first = n;
				child_disabled = 0;
				child_flags = 0;
			}
			pos += ALIGN4(nlen + 1);
		} else if (tok == FDT_END_NODE) {
			/*
			 * Like the kernel's fdt_scan_reserved_mem(), a child whose status
			 * is not "okay"/"ok" reserves nothing: drop what it contributed.
			 * Otherwise apply the collected no-map/reusable flags to all reg
			 * tuples emitted by this child (property order is arbitrary in FDT).
			 */
			if (in_rsvmem_at >= 0 && depth == in_rsvmem_at + 1) {
				if (child_disabled) {
					n = child_first;
				} else if (flags) {
					size_t k;
					for (k = child_first; k < n; k++)
						flags[k] = child_flags;
				}
				child_disabled = 0;
				child_flags = 0;
			}
			if (in_rsvmem_at >= 0 && depth == in_rsvmem_at)
				in_rsvmem_at = -1;
			depth--;
		} else if (tok == FDT_PROP) {
			uint32_t plen, nameoff;
			const char *pname;
			const uint8_t *pdata;

			if (pos + 8 > end)
				break;
			plen = be32_load(dtb + pos);
			nameoff = be32_load(dtb + pos + 4);
			pdata = dtb + pos + 8;
			if (pos + 8 + plen > end)
				break;
			if (hdr.off_dt_strings + nameoff >= len) {
				pos += 8 + ALIGN4(plen);
				continue;
			}
			pname = (const char *)(dtb + hdr.off_dt_strings + nameoff);

			/* Track #address-cells/#size-cells on the reserved-memory node itself. */
			if (in_rsvmem_at >= 0 && depth == in_rsvmem_at) {
				if (strcmp(pname, "#address-cells") == 0 && plen == 4)
					rm_addr_cells = be32_load(pdata);
				else if (strcmp(pname, "#size-cells") == 0 && plen == 4)
					rm_size_cells = be32_load(pdata);
			}

			if (in_rsvmem_at >= 0 && depth == in_rsvmem_at + 1) {
				if (strcmp(pname, "status") == 0 &&
				    !((plen == 5 && memcmp(pdata, "okay", 5) == 0) ||
				      (plen == 3 && memcmp(pdata, "ok", 3) == 0)))
					child_disabled = 1;
				else if (strcmp(pname, "no-map") == 0)
					child_flags |= FDT_RSV_NO_MAP;
				else if (strcmp(pname, "reusable") == 0)
					child_flags |= FDT_RSV_REUSABLE;
			}

			/* reg on a direct child of reserved-memory = a reserved region. */
			if (in_rsvmem_at >= 0 && depth == in_rsvmem_at + 1 &&
			    strcmp(pname, "reg") == 0 &&
			    (rm_addr_cells == 1 || rm_addr_cells == 2) &&
			    (rm_size_cells == 1 || rm_size_cells == 2)) {
				uint32_t tuple = (rm_addr_cells + rm_size_cells) * 4U;
				uint32_t off = 0;
				while (tuple > 0 && off + tuple <= plen) {
					uint64_t a = (rm_addr_cells == 2)
						? be64_load(pdata + off)
						: be32_load(pdata + off);
					uint64_t s = (rm_size_cells == 2)
						? be64_load(pdata + off + rm_addr_cells * 4U)
						: be32_load(pdata + off + rm_addr_cells * 4U);
					off += tuple;
					if (s == 0)
						continue;
					if (n < max) {
						starts[n] = a;
						sizes[n] = s;
						if (flags)
							flags[n] = 0;
						n++;
					} else {
						overflow = 1;
					}
				}
			}
			pos += 8 + ALIGN4(plen);
		} else if (tok == FDT_NOP) {
			/* nothing */
		} else if (tok == FDT_END) {
			break;
		} else {
			break;
		}
	}

	if (out_n)
		*out_n = n;
	return overflow ? -ENOSPC : 0;
}

int fdt_collect_reserved(const uint8_t *dtb, size_t len,
                         uint64_t *starts, uint64_t *sizes, size_t max, size_t *out_n)
{
	return fdt_collect_reserved_ex(dtb, len, starts, sizes, NULL, max, out_n);
}

int fdt_patch_chosen_ex(const uint8_t *in_dtb, size_t in_len,
                        const char *bootargs,
                        uint64_t initrd_start, uint64_t initrd_end,
                        uint64_t extra_rsv_addr, uint64_t extra_rsv_size,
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

	/* Copy existing mem_rsvmap entries (excluding terminator), optionally append extra, then (0, 0). */
	rsv_pos = hdr.off_mem_rsvmap;
	while (rsv_pos + 16 <= hdr.totalsize) {
		uint64_t addr = be64_load(in_dtb + rsv_pos);
		uint64_t size = be64_load(in_dtb + rsv_pos + 8);
		rsv_pos += 16;
		if (addr == 0 && size == 0)
			break;
		if (db_append(&rsv, in_dtb + rsv_pos - 16, 16) != 0)
			goto fail;
	}
	if (extra_rsv_size > 0) {
		uint8_t pair[16];
		be64_store(pair, extra_rsv_addr);
		be64_store(pair + 8, extra_rsv_size);
		if (db_append(&rsv, pair, sizeof(pair)) != 0)
			goto fail;
	}
	if (db_append_zeros(&rsv, 16) != 0)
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

int fdt_patch_chosen(const uint8_t *in_dtb, size_t in_len,
                     const char *bootargs,
                     uint64_t initrd_start, uint64_t initrd_end,
                     uint8_t **out_dtb, size_t *out_len)
{
	return fdt_patch_chosen_ex(in_dtb, in_len, bootargs, initrd_start, initrd_end, 0, 0, out_dtb, out_len);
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
