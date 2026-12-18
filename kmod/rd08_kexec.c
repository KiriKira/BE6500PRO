#include "mi54_mod_abi.h"

#define KEXEC_DEVICE_NAME "rd08_kexec"

_Static_assert(sizeof(struct rd08_kexec_trace) == 0x60, "rd08_kexec_trace size mismatch");
_Static_assert(__builtin_offsetof(struct rd08_kexec_trace, stage) == 0x04, "trace.stage offset");
_Static_assert(__builtin_offsetof(struct rd08_kexec_trace, bytes_copied) == 0x40, "trace.bytes_copied offset");
_Static_assert(__builtin_offsetof(struct rd08_kexec_trace, kernel_hdr0) == 0x48, "trace.kernel_hdr0 offset");
_Static_assert(__builtin_offsetof(struct rd08_kexec_trace, kernel_magic) == 0x50, "trace.kernel_magic offset");
_Static_assert(__builtin_offsetof(struct rd08_kexec_trace, dtb_magic) == 0x54, "trace.dtb_magic offset");

/* Copy table entry (24 bytes, matches arm64_trampoline.S) */
struct rd08_copy_entry {
	uint64_t src_pa;
	uint64_t dst_pa;
	uint64_t len;
};

#define ENTRIES_PER_TABLE_PAGE  ((PAGE_SIZE / sizeof(struct rd08_copy_entry)) - 1U)

/* Stage page tracking node allocated via __kmalloc */
struct rd08_alloc_node {
	void *va;
	uint64_t pa;
	struct rd08_alloc_node *next;
};

struct rd08_seg_info {
	uint64_t dst_pa;
	uint64_t size;
	uint32_t flags;
};

/* Global kexec staging state (single-user / root only) */
static struct {
	int syms_set;
	struct rd08_kexec_syms syms;

	uint32_t nr_segments;
	struct rd08_seg_info segments[RD08_MAX_SEGMENTS];
	uint64_t min_dst_pa;
	uint64_t max_dst_pa;

	int boot_set;
	struct rd08_kexec_boot boot;

	uint32_t nr_pages;
	struct rd08_alloc_node *payload_pages;
	struct rd08_alloc_node *table_pages;
	struct rd08_copy_entry *cur_table;
	uint32_t cur_table_idx;
	uint64_t table_head_pa;
} g_kexec;

extern const uint8_t rd08_arm64_trampoline_start[];
extern const uint8_t rd08_arm64_trampoline_end[];

static inline void dsb_sy(void)
{
	__asm__ volatile("dsb sy" : : : "memory");
}

static inline void isb_all(void)
{
	__asm__ volatile("isb" : : : "memory");
}

static void inline_flush_dcache_range(const void *addr, size_t len)
{
	uint64_t ctr, line_sz, start, end;

	if (g_kexec.syms.flush_dcache_area) {
		void (*fn)(const void *, size_t) =
			(void (*)(const void *, size_t))(uintptr_t)g_kexec.syms.flush_dcache_area;
		fn(addr, len);
		return;
	}

	__asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
	line_sz = 4ULL << ((ctr >> 16) & 0xfULL);
	start = (uint64_t)(uintptr_t)addr & ~(line_sz - 1ULL);
	end = (uint64_t)(uintptr_t)addr + len;
	for (; start < end; start += line_sz)
		__asm__ volatile("dc civac, %0" : : "r"(start) : "memory");
	dsb_sy();
}

static int ranges_overlap(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1)
{
	return (a0 < b1) && (b0 < a1);
}

static int is_safe_dst_range(uint64_t pa, uint64_t size)
{
	uint64_t end;

	if (size == 0)
		return 0;
	end = pa + size;
	if (end < pa)
		return 0;
	if (pa < RD08_SAFE_RAM_START || end > RD08_SAFE_RAM_END)
		return 0;
	if (ranges_overlap(pa, end, RD08_RAMOOPS_ADDR, RD08_TRACE_PHYS_ADDR + RD08_TRACE_SIZE))
		return 0;
	if (ranges_overlap(pa, end, RD08_TRACE_LOW_PHYS_ADDR, RD08_TRACE_LOW_PHYS_ADDR + RD08_TRACE_SIZE))
		return 0;
	return 1;
}

/*
 * Allocate a 4KB kernel page whose hardware-translated physical address does NOT
 * fall into [avoid_start, avoid_end), ramoops, or kexec Flight Recorder trace page.
 * Rejected pages are held temporarily to defeat PCP LIFO reuse and freed once
 * a valid page is obtained.
 */
static void *alloc_safe_page(uint64_t avoid_start, uint64_t avoid_end, uint64_t *out_pa)
{
	void *rej_head = NULL;
	void *chosen = NULL;
	uint64_t pa = 0;
	int attempts = 0;

	while (attempts < 4096) {
		void *pg = (void *)(uintptr_t)__get_free_pages(GFP_KERNEL, 0);
		if (!pg)
			break;
		pa = arm64_va_to_pa_hw(pg);
		if (pa != 0 &&
		    !ranges_overlap(pa, pa + PAGE_SIZE, RD08_RAMOOPS_ADDR, RD08_TRACE_PHYS_ADDR + RD08_TRACE_SIZE) &&
		    !ranges_overlap(pa, pa + PAGE_SIZE, RD08_TRACE_LOW_PHYS_ADDR, RD08_TRACE_LOW_PHYS_ADDR + RD08_TRACE_SIZE) &&
		    !(avoid_end > avoid_start && ranges_overlap(pa, pa + PAGE_SIZE, avoid_start, avoid_end))) {
			chosen = pg;
			break;
		}
		/* Chain rejected page on temporary LIFO list via its first 8 bytes */
		*(void **)pg = rej_head;
		rej_head = pg;
		attempts++;
	}

	while (rej_head) {
		void *next = *(void **)rej_head;
		free_pages((unsigned long)(uintptr_t)rej_head, 0);
		rej_head = next;
	}

	if (chosen && out_pa)
		*out_pa = pa;
	return chosen;
}

static int track_alloc(struct rd08_alloc_node **head, void *va, uint64_t pa)
{
	struct rd08_alloc_node *node = __kmalloc(sizeof(*node), GFP_KERNEL);
	if (!node)
		return -ENOMEM;
	node->va = va;
	node->pa = pa;
	node->next = *head;
	*head = node;
	return 0;
}

static void free_alloc_list(struct rd08_alloc_node **head)
{
	struct rd08_alloc_node *cur = *head;
	while (cur) {
		struct rd08_alloc_node *next = cur->next;
		if (cur->va)
			free_pages((unsigned long)(uintptr_t)cur->va, 0);
		kfree(cur);
		cur = next;
	}
	*head = NULL;
}

static void kexec_reset_state(void)
{
	free_alloc_list(&g_kexec.payload_pages);
	free_alloc_list(&g_kexec.table_pages);
	g_kexec.nr_segments = 0;
	g_kexec.nr_pages = 0;
	g_kexec.min_dst_pa = 0;
	g_kexec.max_dst_pa = 0;
	g_kexec.boot_set = 0;
	g_kexec.cur_table = NULL;
	g_kexec.cur_table_idx = 0;
	g_kexec.table_head_pa = 0;
	memset(&g_kexec.segments, 0, sizeof(g_kexec.segments));
	memset(&g_kexec.boot, 0, sizeof(g_kexec.boot));
}

static int append_copy_entry(uint64_t src_pa, uint64_t dst_pa, uint64_t len)
{
	if (!g_kexec.cur_table) {
		uint64_t pa = 0;
		void *pg = alloc_safe_page(g_kexec.min_dst_pa, g_kexec.max_dst_pa, &pa);
		if (!pg)
			return -ENOMEM;
		memset(pg, 0, PAGE_SIZE);
		if (track_alloc(&g_kexec.table_pages, pg, pa) != 0) {
			free_pages((unsigned long)(uintptr_t)pg, 0);
			return -ENOMEM;
		}
		g_kexec.cur_table = (struct rd08_copy_entry *)pg;
		g_kexec.cur_table_idx = 0;
		g_kexec.table_head_pa = pa;
	}

	if (g_kexec.cur_table_idx >= ENTRIES_PER_TABLE_PAGE) {
		uint64_t next_pa = 0;
		void *next_pg = alloc_safe_page(g_kexec.min_dst_pa, g_kexec.max_dst_pa, &next_pa);
		if (!next_pg)
			return -ENOMEM;
		memset(next_pg, 0, PAGE_SIZE);
		if (track_alloc(&g_kexec.table_pages, next_pg, next_pa) != 0) {
			free_pages((unsigned long)(uintptr_t)next_pg, 0);
			return -ENOMEM;
		}
		/* Sentinel chain entry at slot ENTRIES_PER_TABLE_PAGE */
		g_kexec.cur_table[ENTRIES_PER_TABLE_PAGE].src_pa = next_pa;
		g_kexec.cur_table[ENTRIES_PER_TABLE_PAGE].dst_pa = 0;
		g_kexec.cur_table[ENTRIES_PER_TABLE_PAGE].len = 0;
		g_kexec.cur_table = (struct rd08_copy_entry *)next_pg;
		g_kexec.cur_table_idx = 0;
	}

	g_kexec.cur_table[g_kexec.cur_table_idx].src_pa = src_pa;
	g_kexec.cur_table[g_kexec.cur_table_idx].dst_pa = dst_pa;
	g_kexec.cur_table[g_kexec.cur_table_idx].len = len;
	g_kexec.cur_table_idx++;
	return 0;
}

static int handle_add_segment(const struct rd08_kexec_segment *seg)
{
	uint64_t off;
	uint64_t seg_end;
	uint32_t i;

	if (g_kexec.nr_segments >= RD08_MAX_SEGMENTS)
		return -EINVAL;
	if (!is_safe_dst_range(seg->dst_pa, seg->size))
		return -EINVAL;
	if (!seg->user_buf)
		return -EINVAL;

	seg_end = seg->dst_pa + seg->size;
	for (i = 0; i < g_kexec.nr_segments; i++) {
		uint64_t e0 = g_kexec.segments[i].dst_pa;
		uint64_t e1 = e0 + g_kexec.segments[i].size;
		if (ranges_overlap(seg->dst_pa, seg_end, e0, e1))
			return -EINVAL;
	}

	if (g_kexec.boot_set && g_kexec.boot.range_end > g_kexec.boot.range_start) {
		if (g_kexec.min_dst_pa == 0 || g_kexec.boot.range_start < g_kexec.min_dst_pa)
			g_kexec.min_dst_pa = g_kexec.boot.range_start;
		if (g_kexec.boot.range_end > g_kexec.max_dst_pa)
			g_kexec.max_dst_pa = g_kexec.boot.range_end;
	}
	if (g_kexec.nr_segments == 0 || seg->dst_pa < g_kexec.min_dst_pa)
		g_kexec.min_dst_pa = seg->dst_pa;
	if (seg_end > g_kexec.max_dst_pa)
		g_kexec.max_dst_pa = seg_end;

	for (off = 0; off < seg->size; ) {
		uint64_t chunk = seg->size - off;
		uint64_t pa = 0;
		void *pg;

		if (chunk > PAGE_SIZE)
			chunk = PAGE_SIZE;
		if (g_kexec.nr_pages >= RD08_MAX_COPY_ENTRIES)
			return -ENOMEM;

		pg = alloc_safe_page(g_kexec.min_dst_pa, g_kexec.max_dst_pa, &pa);
		if (!pg)
			return -ENOMEM;

		if (chunk < PAGE_SIZE)
			memset(pg, 0, PAGE_SIZE);
		if (mi54_copy_from_user(pg, (const void *)(uintptr_t)(seg->user_buf + off), (unsigned long)chunk) != 0) {
			free_pages((unsigned long)(uintptr_t)pg, 0);
			return -EFAULT;
		}
		if (track_alloc(&g_kexec.payload_pages, pg, pa) != 0) {
			free_pages((unsigned long)(uintptr_t)pg, 0);
			return -ENOMEM;
		}
		if (append_copy_entry(pa, seg->dst_pa + off, chunk) != 0)
			return -ENOMEM;

		g_kexec.nr_pages++;
		off += chunk;
	}

	g_kexec.segments[g_kexec.nr_segments].dst_pa = seg->dst_pa;
	g_kexec.segments[g_kexec.nr_segments].size = seg->size;
	g_kexec.segments[g_kexec.nr_segments].flags = seg->flags;
	g_kexec.nr_segments++;
	return 0;
}

static void *map_kpss_watchdog(void)
{
	typedef void *(*ioremap_fn)(uint64_t phys_addr, size_t size, uint64_t prot);
	/* PROT_DEVICE_nGnRE = PTE_TYPE_PAGE(3) | MT_DEVICE_nGnRE(1<<2) | SH(3<<8) | AF(1<<10) | WRITE(1<<51) | PXN(1<<53) | UXN(1<<54) */
	const uint64_t prot_dev_ngnre =
		(1ULL << 0) | (1ULL << 1) | (1ULL << 2) | (3ULL << 8) |
		(1ULL << 10) | (1ULL << 51) | (1ULL << 53) | (1ULL << 54);

	if (!(g_kexec.boot.flags & (RD08_BOOT_FLAG_PING_WDT | RD08_BOOT_FLAG_DRY_RUN)))
		return NULL;
	if (!g_kexec.syms.__ioremap)
		return NULL;

	return ((ioremap_fn)(uintptr_t)g_kexec.syms.__ioremap)(RD08_WDT_PHYS_BASE, PAGE_SIZE, prot_dev_ngnre);
}

static void unmap_kpss_watchdog(void *wdt_base)
{
	if (wdt_base && g_kexec.syms.iounmap)
		((void (*)(void *))(uintptr_t)g_kexec.syms.iounmap)(wdt_base);
}

static void read_kpss_watchdog_regs(void *wdt_base, uint32_t *en, uint32_t *sts, uint32_t *bark, uint32_t *bite)
{
	volatile uint32_t *reg_en   = (volatile uint32_t *)((uint8_t *)wdt_base + RD08_WDT_REG_EN);
	volatile uint32_t *reg_sts  = (volatile uint32_t *)((uint8_t *)wdt_base + RD08_WDT_REG_STS);
	volatile uint32_t *reg_bark = (volatile uint32_t *)((uint8_t *)wdt_base + RD08_WDT_REG_BARK);
	volatile uint32_t *reg_bite = (volatile uint32_t *)((uint8_t *)wdt_base + RD08_WDT_REG_BITE);

	*en = *reg_en;
	*sts = *reg_sts;
	*bark = *reg_bark;
	*bite = *reg_bite;
}

static uint32_t arm_kpss_watchdog_mapped(void *wdt_base, uint32_t en_val, uint32_t bark_ticks, uint32_t bite_ticks)
{
	volatile uint32_t *reg_rst  = (volatile uint32_t *)((uint8_t *)wdt_base + RD08_WDT_REG_RST);
	volatile uint32_t *reg_en   = (volatile uint32_t *)((uint8_t *)wdt_base + RD08_WDT_REG_EN);
	volatile uint32_t *reg_bark = (volatile uint32_t *)((uint8_t *)wdt_base + RD08_WDT_REG_BARK);
	volatile uint32_t *reg_bite = (volatile uint32_t *)((uint8_t *)wdt_base + RD08_WDT_REG_BITE);

	if (!wdt_base)
		return 0U;

	if (bite_ticks == 0U) {
		uint32_t sec = g_kexec.boot.wdt_timeout_sec;
		if (sec < 10U)
			sec = 10U;
		if (sec > 30U)
			sec = 30U;
		bark_ticks = (sec - 1U) * 32768U;
		bite_ticks = sec * 32768U;
	}

	en_val |= 1U;

	*reg_en = 0U;
	dsb_sy();
	*reg_rst = 1U;
	*reg_bark = bark_ticks;
	*reg_bite = bite_ticks;
	dsb_sy();
	*reg_en = en_val;
	dsb_sy();
	*reg_rst = 1U;
	dsb_sy();

	return *reg_en;
}

static void trace_update(struct rd08_kexec_trace *tr, uint32_t stage)
{
	if (!tr)
		return;
	tr->stage = stage;
	dsb_sy();
	inline_flush_dcache_range(tr, sizeof(*tr));
	dsb_sy();
}

static long handle_exec(void)
{
	uint64_t mpidr, tramp_size;
	void *tramp_va = NULL, *pgd_va = NULL, *pmd_va = NULL, *wdt_base = NULL;
	uint64_t tramp_pa = 0, pgd_pa = 0, pmd_pa = 0;
	uint64_t *pgd, *pmd;
	uint64_t pgd_idx, pmd_idx, sect_base, sect_attr;
	uint64_t tcr, sctlr;
	uint64_t lin_off;
	struct rd08_kexec_trace *tr = NULL;
	struct rd08_alloc_node *n;
	typedef void (*tramp_fn_t)(uint64_t copy_table_pa, uint64_t trace_pa, uint64_t entry_pa, uint64_t dtb_pa);

	if (g_kexec.nr_segments == 0 || !g_kexec.boot_set || !g_kexec.table_head_pa)
		return -EINVAL;
	if (!is_safe_dst_range(g_kexec.boot.entry_pa, PAGE_SIZE) ||
	    !is_safe_dst_range(g_kexec.boot.dtb_pa, PAGE_SIZE))
		return -EINVAL;

	/* Require execution on primary CPU (affinity 0) */
	mpidr = arm64_read_mpidr_el1();
	if ((mpidr & 0xffffffULL) != 0ULL) {
		printk(KERN_ERR "rd08_kexec: must run on CPU0 (MPIDR=0x%llx)\n", (unsigned long long)mpidr);
		return -EBUSY;
	}

	/* Verify no staged payload or table page overlaps any destination segment */
	for (n = g_kexec.payload_pages; n; n = n->next) {
		uint32_t i;
		for (i = 0; i < g_kexec.nr_segments; i++) {
			uint64_t s0 = g_kexec.segments[i].dst_pa;
			uint64_t s1 = s0 + g_kexec.segments[i].size;
			if (ranges_overlap(n->pa, n->pa + PAGE_SIZE, s0, s1)) {
				printk(KERN_ERR "rd08_kexec: staging page 0x%llx overlaps seg %u\n",
				       (unsigned long long)n->pa, i);
				return -EFAULT;
			}
		}
	}
	for (n = g_kexec.table_pages; n; n = n->next) {
		uint32_t i;
		for (i = 0; i < g_kexec.nr_segments; i++) {
			uint64_t s0 = g_kexec.segments[i].dst_pa;
			uint64_t s1 = s0 + g_kexec.segments[i].size;
			if (ranges_overlap(n->pa, n->pa + PAGE_SIZE, s0, s1)) {
				printk(KERN_ERR "rd08_kexec: table page 0x%llx overlaps seg %u\n",
				       (unsigned long long)n->pa, i);
				return -EFAULT;
			}
		}
	}

	/* Terminate copy table */
	if (g_kexec.cur_table) {
		g_kexec.cur_table[g_kexec.cur_table_idx].src_pa = 0;
		g_kexec.cur_table[g_kexec.cur_table_idx].dst_pa = 0;
		g_kexec.cur_table[g_kexec.cur_table_idx].len = 0;
	}

	tramp_size = (uint64_t)(rd08_arm64_trampoline_end - rd08_arm64_trampoline_start);
	if (tramp_size == 0 || tramp_size > PAGE_SIZE)
		return -EINVAL;

	tramp_va = alloc_safe_page(g_kexec.min_dst_pa, g_kexec.max_dst_pa, &tramp_pa);
	pgd_va = alloc_safe_page(g_kexec.min_dst_pa, g_kexec.max_dst_pa, &pgd_pa);
	pmd_va = alloc_safe_page(g_kexec.min_dst_pa, g_kexec.max_dst_pa, &pmd_pa);
	if (!tramp_va || !pgd_va || !pmd_va) {
		if (tramp_va) free_pages((unsigned long)(uintptr_t)tramp_va, 0);
		if (pgd_va) free_pages((unsigned long)(uintptr_t)pgd_va, 0);
		if (pmd_va) free_pages((unsigned long)(uintptr_t)pmd_va, 0);
		return -ENOMEM;
	}

	memcpy(tramp_va, rd08_arm64_trampoline_start, (size_t)tramp_size);
	memset(pgd_va, 0, PAGE_SIZE);
	memset(pmd_va, 0, PAGE_SIZE);

	/*
	 * Build 3-level (VA_BITS=39, 4KB pages) 2 MiB block idmap for tramp_pa:
	 *   PMD_TYPE_SECT (1) | AttrIndx(MT_NORMAL=4) | AP[2]=1 (RO, safe under WXN)
	 *   | SH=3 (Inner) | AF=1 | UXN=1 | PXN=0
	 */
	pgd_idx = (tramp_pa >> 30) & 0x1ffULL;
	pmd_idx = (tramp_pa >> 21) & 0x1ffULL;
	sect_base = tramp_pa & ~((1ULL << 21) - 1ULL);
	sect_attr = (1ULL << 0) | (4ULL << 2) | (1ULL << 7) | (3ULL << 8) | (1ULL << 10) | (1ULL << 54);

	pgd = (uint64_t *)pgd_va;
	pmd = (uint64_t *)pmd_va;
	pgd[pgd_idx] = pmd_pa | 0x3ULL;
	pmd[pmd_idx] = sect_base | sect_attr;

	printk(KERN_INFO "rd08_kexec: jumping! entry=0x%llx dtb=0x%llx tramp_pa=0x%llx idmap=0x%llx pages=%u\n",
	       (unsigned long long)g_kexec.boot.entry_pa,
	       (unsigned long long)g_kexec.boot.dtb_pa,
	       (unsigned long long)tramp_pa,
	       (unsigned long long)pgd_pa,
	       g_kexec.nr_pages);

	if (g_kexec.boot.flags & RD08_BOOT_FLAG_DRY_RUN) {
		int trace_ok;
		uint32_t en = 0, sts = 0, bark = 0, bite = 0;

		wdt_base = map_kpss_watchdog();
		if (wdt_base) {
			read_kpss_watchdog_regs(wdt_base, &en, &sts, &bark, &bite);
			printk(KERN_INFO "rd08_kexec: dry-run WDT regs base=%p EN=0x%x STS=0x%x BARK=0x%x BITE=0x%x\n",
			       wdt_base, en, sts, bark, bite);
			unmap_kpss_watchdog(wdt_base);
		} else {
			printk(KERN_WARNING "rd08_kexec: dry-run WDT ioremap failed (sym=0x%llx)\n",
			       (unsigned long long)g_kexec.syms.__ioremap);
		}

		lin_off = (uint64_t)(uintptr_t)tramp_va - tramp_pa;
		trace_ok = (arm64_va_to_pa_hw((const void *)(uintptr_t)(RD08_TRACE_LOW_PHYS_ADDR + lin_off)) == RD08_TRACE_LOW_PHYS_ADDR);
		printk(KERN_INFO "rd08_kexec: dry-run flight-recorder linear-map check pa=0x%llx ok=%d\n",
		       (unsigned long long)RD08_TRACE_LOW_PHYS_ADDR, trace_ok);
		free_pages((unsigned long)(uintptr_t)tramp_va, 0);
		free_pages((unsigned long)(uintptr_t)pgd_va, 0);
		free_pages((unsigned long)(uintptr_t)pmd_va, 0);
		return 0;
	}

	/* Hard hardware-WDT interlock BEFORE touching device_shutdown() or flight recorder */
	uint32_t orig_en = 0, orig_sts = 0, orig_bark = 0, orig_bite = 0;
	if (g_kexec.boot.flags & RD08_BOOT_FLAG_PING_WDT) {
		uint32_t en_after;

		wdt_base = map_kpss_watchdog();
		if (!wdt_base) {
			printk(KERN_ERR "rd08_kexec: aborting exec because KPSS WDT ioremap failed\n");
			free_pages((unsigned long)(uintptr_t)tramp_va, 0);
			free_pages((unsigned long)(uintptr_t)pgd_va, 0);
			free_pages((unsigned long)(uintptr_t)pmd_va, 0);
			return -ENODEV;
		}
		read_kpss_watchdog_regs(wdt_base, &orig_en, &orig_sts, &orig_bark, &orig_bite);
		en_after = arm_kpss_watchdog_mapped(wdt_base, orig_en, orig_bark, orig_bite);
		if (!(en_after & 1U)) {
			printk(KERN_ERR "rd08_kexec: aborting exec because KPSS WDT failed to arm (EN=0x%x)\n", en_after);
			unmap_kpss_watchdog(wdt_base);
			free_pages((unsigned long)(uintptr_t)tramp_va, 0);
			free_pages((unsigned long)(uintptr_t)pgd_va, 0);
			free_pages((unsigned long)(uintptr_t)pmd_va, 0);
			return -EIO;
		}
	}

	/* Map low-RAM Flight Recorder (below entry_pa) via linear offset validated against hardware AT S1E1R */
	lin_off = (uint64_t)(uintptr_t)tramp_va - tramp_pa;
	tr = (struct rd08_kexec_trace *)(uintptr_t)(RD08_TRACE_LOW_PHYS_ADDR + lin_off);
	if (arm64_va_to_pa_hw(tr) != RD08_TRACE_LOW_PHYS_ADDR) {
		printk(KERN_WARNING "rd08_kexec: linear map mismatch for trace PA 0x%llx; flight recorder disabled\n",
		       (unsigned long long)RD08_TRACE_LOW_PHYS_ADDR);
		tr = NULL;
	} else {
		memset(tr, 0, sizeof(*tr));
		tr->magic = RD08_TRACE_MAGIC;
		tr->nr_pages = g_kexec.nr_pages;
		tr->current_el = (uint32_t)((arm64_read_sysreg_currentel() >> 2) & 3ULL);
		tr->entry_pa = g_kexec.boot.entry_pa;
		tr->dtb_pa = g_kexec.boot.dtb_pa;
		tr->tramp_pa = tramp_pa;
		tr->pgd_pa = pgd_pa;
		tr->sctlr_el1 = arm64_read_sctlr_el1();
		tr->tcr_el1 = arm64_read_tcr_el1();
		trace_update(tr, RD08_STAGE_EXEC_ENTER);
	}

	if (!(g_kexec.boot.flags & RD08_BOOT_FLAG_SKIP_DEV_SHUTDOWN) && g_kexec.syms.device_shutdown) {
		trace_update(tr, RD08_STAGE_DEV_SHUTDOWN);
		((void (*)(void))(uintptr_t)g_kexec.syms.device_shutdown)();
	}

	if (!(g_kexec.boot.flags & RD08_BOOT_FLAG_SKIP_SYSCORE) && g_kexec.syms.syscore_shutdown) {
		trace_update(tr, RD08_STAGE_SYSCORE);
		((void (*)(void))(uintptr_t)g_kexec.syms.syscore_shutdown)();
	}

	/* Re-arm KPSS WDT unconditionally even if device_shutdown() stopped qcom_wdt */
	if (wdt_base)
		(void)arm_kpss_watchdog_mapped(wdt_base, orig_en, orig_bark, orig_bite);

	/* Mask all interrupts & disable GIC CPU interface */
	__asm__ volatile("msr daifset, #0xf" : : : "memory");
	trace_update(tr, RD08_STAGE_GIC_DOWN);
	if (g_kexec.syms.gic_cpu_if_down)
		((void (*)(int))(uintptr_t)g_kexec.syms.gic_cpu_if_down)(0);

	/* Flush all staged buffers, tables, idmap, and trampoline to PoC */
	for (n = g_kexec.payload_pages; n; n = n->next)
		inline_flush_dcache_range(n->va, PAGE_SIZE);
	for (n = g_kexec.table_pages; n; n = n->next)
		inline_flush_dcache_range(n->va, PAGE_SIZE);
	inline_flush_dcache_range(tramp_va, PAGE_SIZE);
	inline_flush_dcache_range(pgd_va, PAGE_SIZE);
	inline_flush_dcache_range(pmd_va, PAGE_SIZE);
	__asm__ volatile("ic iallu\ndsb sy\nisb" : : : "memory");

	/* Clear WXN if set, install TTBR0_EL1 idmap BEFORE clearing EPD0 / updating TCR_EL1 */
	__asm__ volatile("mrs %0, sctlr_el1" : "=r"(sctlr));
	sctlr &= ~(1ULL << 19); /* clear WXN */
	__asm__ volatile("msr sctlr_el1, %0\nisb" : : "r"(sctlr) : "memory");

	__asm__ volatile("msr ttbr0_el1, %0\nisb" : : "r"(pgd_pa) : "memory");

	__asm__ volatile("mrs %0, tcr_el1" : "=r"(tcr));
	tcr &= ~((1ULL << 7) | 0x3fULL | (3ULL << 14)); /* clear EPD0, T0SZ, TG0 */
	tcr |= 25ULL; /* 64 - 39 = 25 (39-bit VA, 4KB granule) */
	__asm__ volatile(
		"msr tcr_el1, %0\n"
		"isb\n"
		"tlbi vmalle1\n"
		"dsb sy\n"
		"isb\n"
		: : "r"(tcr) : "memory");

	if (tr) {
		tr->sctlr_el1 = sctlr;
		tr->tcr_el1 = tcr;
		trace_update(tr, RD08_STAGE_BRANCH_TRAMP);
	}

	((tramp_fn_t)(uintptr_t)tramp_pa)(
		g_kexec.table_head_pa,
		tr ? RD08_TRACE_LOW_PHYS_ADDR : 0ULL,
		g_kexec.boot.entry_pa,
		g_kexec.boot.dtb_pa);

	/* Unreachable */
	return -EFAULT;
}

static int handle_read_diag(const struct rd08_kexec_read_diag *req)
{
	uint64_t end, off, probe_pa, lin_off;
	void *probe;
	const uint64_t max_len = RD08_RAMOOPS_SIZE + RD08_TRACE_SIZE;
	const uint64_t diag_hi_end = RD08_TRACE_PHYS_ADDR + RD08_TRACE_SIZE;
	const uint64_t diag_lo_end = RD08_TRACE_LOW_PHYS_ADDR + RD08_TRACE_SIZE;

	if (!req || req->size == 0 || req->size > max_len || !req->user_buf)
		return -EINVAL;
	end = req->phys_addr + req->size;
	if (end < req->phys_addr)
		return -EINVAL;
	if (!((req->phys_addr >= RD08_RAMOOPS_ADDR && end <= diag_hi_end) ||
	      (req->phys_addr >= RD08_TRACE_LOW_PHYS_ADDR && end <= diag_lo_end)))
		return -EINVAL;

	probe = (void *)(uintptr_t)__get_free_pages(GFP_KERNEL, 0);
	if (!probe)
		return -ENOMEM;
	probe_pa = arm64_va_to_pa_hw(probe);
	free_pages((unsigned long)(uintptr_t)probe, 0);
	if (probe_pa == 0)
		return -EFAULT;
	lin_off = (uint64_t)(uintptr_t)probe - probe_pa;

	for (off = 0; off < req->size; ) {
		uint64_t cur_pa = req->phys_addr + off;
		uint64_t page_off = cur_pa & (PAGE_SIZE - 1ULL);
		uint64_t chunk = PAGE_SIZE - page_off;
		const void *va;

		if (chunk > req->size - off)
			chunk = req->size - off;
		va = (const void *)(uintptr_t)(cur_pa + lin_off);
		if (arm64_va_to_pa_hw(va) != cur_pa)
			return -EFAULT;
		if (mi54_copy_to_user((void *)(uintptr_t)(req->user_buf + off), va, (unsigned long)chunk) != 0)
			return -EFAULT;
		off += chunk;
	}

	return 0;
}

static int kexec_dev_open(void *inode, void *file)
{
	(void)inode;
	(void)file;
	return 0;
}

static int kexec_dev_release(void *inode, void *file)
{
	(void)inode;
	(void)file;
	return 0;
}

static long kexec_dev_ioctl(void *file, unsigned int cmd, unsigned long arg)
{
	(void)file;

	switch (cmd) {
	case RD08_KEXEC_IOC_RESET:
		kexec_reset_state();
		return 0;

	case RD08_KEXEC_IOC_SET_SYMS: {
		struct rd08_kexec_syms syms;
		if (mi54_copy_from_user(&syms, (const void *)(uintptr_t)arg, sizeof(syms)) != 0)
			return -EFAULT;
		g_kexec.syms = syms;
		g_kexec.syms_set = 1;
		return 0;
	}

	case RD08_KEXEC_IOC_ADD_SEGMENT: {
		struct rd08_kexec_segment seg;
		if (mi54_copy_from_user(&seg, (const void *)(uintptr_t)arg, sizeof(seg)) != 0)
			return -EFAULT;
		return handle_add_segment(&seg);
	}

	case RD08_KEXEC_IOC_SET_BOOT: {
		struct rd08_kexec_boot boot;
		if (mi54_copy_from_user(&boot, (const void *)(uintptr_t)arg, sizeof(boot)) != 0)
			return -EFAULT;
		if (!is_safe_dst_range(boot.entry_pa, PAGE_SIZE) ||
		    !is_safe_dst_range(boot.dtb_pa, PAGE_SIZE))
			return -EINVAL;
		g_kexec.boot = boot;
		g_kexec.boot_set = 1;
		return 0;
	}

	case RD08_KEXEC_IOC_STATUS: {
		struct rd08_kexec_status st;
		memset(&st, 0, sizeof(st));
		st.nr_segments = g_kexec.nr_segments;
		st.nr_pages = g_kexec.nr_pages;
		st.current_el = (uint32_t)((arm64_read_sysreg_currentel() >> 2) & 3ULL);
		st.wdt_armed = (g_kexec.boot.flags & RD08_BOOT_FLAG_PING_WDT) ? 1U : 0U;
		if (mi54_copy_to_user((void *)(uintptr_t)arg, &st, sizeof(st)) != 0)
			return -EFAULT;
		return 0;
	}

	case RD08_KEXEC_IOC_EXEC:
		return handle_exec();

	case RD08_KEXEC_IOC_READ_DIAG: {
		struct rd08_kexec_read_diag req;
		if (mi54_copy_from_user(&req, (const void *)(uintptr_t)arg, sizeof(req)) != 0)
			return -EFAULT;
		return handle_read_diag(&req);
	}

	default:
		return -EINVAL;
	}
}

extern struct mi54_module __this_module;

static const struct mi54_file_operations kexec_fops = {
	.owner = &__this_module,
	.open = kexec_dev_open,
	.release = kexec_dev_release,
	.unlocked_ioctl = kexec_dev_ioctl,
};

static struct mi54_miscdevice kexec_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = KEXEC_DEVICE_NAME,
	.fops = &kexec_fops,
	.mode = 0600,
};

static int rd08_kexec_init(void)
{
	int ret;

	memset(&g_kexec, 0, sizeof(g_kexec));
	/* Auto-resolve optional symbols if caller doesn't override */
	g_kexec.syms.device_shutdown = kallsyms_lookup_name("device_shutdown");
	g_kexec.syms.syscore_shutdown = kallsyms_lookup_name("syscore_shutdown");
	g_kexec.syms.gic_cpu_if_down = kallsyms_lookup_name("gic_cpu_if_down");
	g_kexec.syms.flush_dcache_area = kallsyms_lookup_name("__flush_dcache_area");
	g_kexec.syms.smp_send_stop = kallsyms_lookup_name("smp_send_stop");
	g_kexec.syms.__ioremap = kallsyms_lookup_name("__ioremap");
	g_kexec.syms.iounmap = kallsyms_lookup_name("iounmap");

	ret = misc_register(&kexec_miscdev);
	if (ret != 0) {
		printk(KERN_ERR "rd08_kexec: misc_register failed (%d)\n", ret);
		return ret;
	}
	printk(KERN_INFO "rd08_kexec: registered /dev/%s (EL=%llu)\n",
	       KEXEC_DEVICE_NAME,
	       (unsigned long long)((arm64_read_sysreg_currentel() >> 2) & 3ULL));
	return 0;
}

static void rd08_kexec_exit(void)
{
	misc_deregister(&kexec_miscdev);
	kexec_reset_state();
	printk(KERN_INFO "rd08_kexec: unloaded\n");
}

MI54_DEFINE_MODULE("rd08_kexec", rd08_kexec_init, rd08_kexec_exit);
