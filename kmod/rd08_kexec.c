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

	/*
	 * Pages rejected by alloc_safe_page (wrong PA) are chained here via their
	 * first 8 bytes and held until RESET, so repeated allocation does not keep
	 * handing the same bad pages back (previously O(n^2), could hit ENOMEM).
	 */
	void *reject_pages;

	/*
	 * Owned 4 KiB flight-recorder page allocated via alloc_safe_page() and
	 * freed on RESET / unload. Never write to unowned fixed-address stock RAM.
	 */
	void *trace_va;
	uint64_t trace_pa;

	/*
	 * Set when ADD_SEGMENT fails after it already appended copy entries for
	 * part of a segment. The copy table then describes bytes that no recorded
	 * segment owns (no overlap check covers them), so EXEC / further
	 * ADD_SEGMENT / SET_BOOT are refused until RESET throws everything away.
	 */
	int poisoned;
} g_kexec;

/* Optional data symbol (only exists if CONFIG_KEXEC_CORE=y && CONFIG_KALLSYMS_ALL=y). */
static uint64_t g_sym_kexec_in_progress;

/*
 * Exclusive-open and ioctl serialization latches. g_kexec staging state has no
 * kernel mutex (freestanding ABI); g_open_latch blocks a second opener, and
 * g_ioctl_latch serializes concurrent ioctls on the same fd (e.g. dup()/threads).
 */
static volatile int g_open_latch;
static volatile int g_ioctl_latch;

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

/*
 * Inline LL/SC atomics. __sync_* builtins would emit GCC out-of-line atomic
 * helpers (e.g. __aarch64_swp4_sync) that the stock kernel does not export,
 * so hand-roll ldaxr/stlxr to keep the freestanding symbol set clean.
 */
static inline int rd08_atomic_xchg(volatile int *p, int newv)
{
	int old, tmp;
	__asm__ volatile(
		"1:	ldaxr	%w0, [%2]\n"
		"	stlxr	%w1, %w3, [%2]\n"
		"	cbnz	%w1, 1b\n"
		: "=&r"(old), "=&r"(tmp)
		: "r"(p), "r"(newv)
		: "memory");
	return old;
}

static inline void rd08_atomic_set_zero(volatile int *p)
{
	__asm__ volatile("stlr	wzr, [%0]" : : "r"(p) : "memory");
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
	if (ranges_overlap(pa, end, RD08_RAMOOPS_ADDR, RD08_RAMOOPS_ADDR + RD08_RAMOOPS_SIZE) ||
	    ranges_overlap(pa, end, RD08_TRACE_PHYS_ADDR, RD08_TRACE_PHYS_ADDR + RD08_TRACE_SIZE))
		return 0;
	return 1;
}

/*
 * Allocate a 4KB kernel page whose hardware-translated physical address does NOT
 * fall into [avoid_start, avoid_end), ramoops, or legacy diagnostic trace page.
 * When max_pa > min_pa, the returned PA is also constrained to [min_pa, max_pa).
 * Rejected pages are held persistently until kexec_reset_state() to defeat PCP
 * LIFO reuse.
 */
static void *alloc_safe_page_bounded(uint64_t min_pa, uint64_t max_pa,
                                     uint64_t avoid_start, uint64_t avoid_end,
                                     uint64_t *out_pa)
{
	void *chosen = NULL;
	uint64_t pa = 0;
	int attempts = 0;

	while (attempts < 4096) {
		void *pg = (void *)(uintptr_t)__get_free_pages(GFP_KERNEL, 0);
		if (!pg)
			break;
		pa = arm64_va_to_pa_hw(pg);
		if (pa != 0 &&
		    !(max_pa > min_pa && (pa < min_pa || (pa + PAGE_SIZE) > max_pa)) &&
		    !ranges_overlap(pa, pa + PAGE_SIZE, RD08_RAMOOPS_ADDR, RD08_RAMOOPS_ADDR + RD08_RAMOOPS_SIZE) &&
		    !ranges_overlap(pa, pa + PAGE_SIZE, RD08_TRACE_PHYS_ADDR, RD08_TRACE_PHYS_ADDR + RD08_TRACE_SIZE) &&
		    !(avoid_end > avoid_start && ranges_overlap(pa, pa + PAGE_SIZE, avoid_start, avoid_end))) {
			chosen = pg;
			break;
		}
		/*
		 * Hold rejected pages on a PERSISTENT list (chained via their first
		 * 8 bytes) until kexec_reset_state(). Freeing them here would let the
		 * buddy/PCP allocator hand the same wrong-PA pages straight back on
		 * the next call -- O(n^2) and a path to spurious ENOMEM.
		 */
		*(void **)pg = g_kexec.reject_pages;
		g_kexec.reject_pages = pg;
		attempts++;
	}

	if (chosen && out_pa)
		*out_pa = pa;
	return chosen;
}

static void *alloc_safe_page(uint64_t avoid_start, uint64_t avoid_end, uint64_t *out_pa)
{
	return alloc_safe_page_bounded(0ULL, 0ULL, avoid_start, avoid_end, out_pa);
}

static void free_reject_pages(void)
{
	void *p = g_kexec.reject_pages;
	while (p) {
		void *next = *(void **)p;
		free_pages((unsigned long)(uintptr_t)p, 0);
		p = next;
	}
	g_kexec.reject_pages = NULL;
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
	free_reject_pages();
	if (g_kexec.trace_va) {
		free_pages((unsigned long)(uintptr_t)g_kexec.trace_va, 0);
		g_kexec.trace_va = NULL;
		g_kexec.trace_pa = 0;
	}
	g_kexec.nr_segments = 0;
	g_kexec.nr_pages = 0;
	g_kexec.min_dst_pa = 0;
	g_kexec.max_dst_pa = 0;
	g_kexec.boot_set = 0;
	g_kexec.poisoned = 0;
	g_kexec.cur_table = NULL;
	g_kexec.cur_table_idx = 0;
	g_kexec.table_head_pa = 0;
	memset(&g_kexec.segments, 0, sizeof(g_kexec.segments));
	memset(&g_kexec.boot, 0, sizeof(g_kexec.boot));
}

static int ensure_owned_trace_page(uint64_t avoid_start, uint64_t avoid_end)
{
	void *best_pg = NULL;
	uint64_t best_pa = 0;
	void *extra_list = NULL;
	int i;

	if (g_kexec.trace_va &&
	    g_kexec.trace_pa >= RD08_SAFE_RAM_START &&
	    (g_kexec.trace_pa + PAGE_SIZE) <= RD08_SAFE_RAM_END &&
	    !(avoid_end > avoid_start &&
	      ranges_overlap(g_kexec.trace_pa, g_kexec.trace_pa + PAGE_SIZE, avoid_start, avoid_end))) {
		return 0;
	}
	if (g_kexec.trace_va) {
		free_pages((unsigned long)(uintptr_t)g_kexec.trace_va, 0);
		g_kexec.trace_va = NULL;
		g_kexec.trace_pa = 0;
	}

	/*
	 * Restrict the owned flight-recorder page to [RD08_SAFE_RAM_START,
	 * RD08_SAFE_RAM_END) (above all Stage-2 firmware carveouts). Strongly
	 * prefer [RD08_SAFE_RAM_START, 0x60000000) first so stock 5.4's
	 * top-down early allocator does not overwrite the trace page on
	 * rollback; fall back to the full safe window only if low RAM is
	 * exhausted.
	 */
	best_pg = alloc_safe_page_bounded(RD08_SAFE_RAM_START,
	                                  0x60000000ULL,
	                                  avoid_start, avoid_end, &best_pa);
	if (!best_pg) {
		for (i = 0; i < 32; i++) {
			uint64_t pa = 0;
			void *pg = alloc_safe_page_bounded(RD08_SAFE_RAM_START,
			                                   RD08_SAFE_RAM_END,
			                                   avoid_start, avoid_end, &pa);
			if (!pg)
				break;
			if (!best_pg || pa < best_pa) {
				if (best_pg) {
					*(void **)best_pg = extra_list;
					extra_list = best_pg;
				}
				best_pg = pg;
				best_pa = pa;
			} else {
				*(void **)pg = extra_list;
				extra_list = pg;
			}
		}
		while (extra_list) {
			void *next = *(void **)extra_list;
			free_pages((unsigned long)(uintptr_t)extra_list, 0);
			extra_list = next;
		}
	}
	if (!best_pg)
		return -ENOMEM;
	memset(best_pg, 0, PAGE_SIZE);
	g_kexec.trace_va = best_pg;
	g_kexec.trace_pa = best_pa;
	return 0;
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

static int stage_segment(const struct rd08_kexec_segment *seg);

static int handle_add_segment(const struct rd08_kexec_segment *seg)
{
	uint32_t pages_before = g_kexec.nr_pages;
	uint32_t i;
	int ret;

	if (g_kexec.poisoned) {
		printk(KERN_ERR "rd08_kexec: state poisoned by an earlier failed ADD_SEGMENT; RESET first\n");
		return -EINVAL;
	}
	if (g_kexec.nr_segments >= RD08_MAX_SEGMENTS)
		return -EINVAL;
	/*
	 * Require SET_BOOT first so min/max_dst_pa is anchored to the boot window
	 * before the first segment. Otherwise the first ADD_SEGMENT would seed
	 * min_dst_pa from its own dst_pa and the allocator could hand out pages
	 * inside the boot range.
	 */
	if (!g_kexec.boot_set || g_kexec.boot.range_end <= g_kexec.boot.range_start)
		return -EINVAL;
	if (!is_safe_dst_range(seg->dst_pa, seg->size))
		return -EINVAL;
	if (!seg->user_buf)
		return -EINVAL;
	/*
	 * The trampoline copies 8 bytes at a time with the MMU off, where every
	 * data access is Device memory: a misaligned 64-bit store takes an
	 * alignment fault there, with no vector table to catch it. Every staged
	 * source page is page-aligned and each chunk advances dst by PAGE_SIZE,
	 * so 8-byte alignment of dst_pa is the whole requirement.
	 */
	if (seg->dst_pa & 7ULL) {
		printk(KERN_ERR "rd08_kexec: segment dst_pa 0x%llx is not 8-byte aligned\n",
		       (unsigned long long)seg->dst_pa);
		return -EINVAL;
	}

	for (i = 0; i < g_kexec.nr_segments; i++) {
		uint64_t e0 = g_kexec.segments[i].dst_pa;
		uint64_t e1 = e0 + g_kexec.segments[i].size;
		if (ranges_overlap(seg->dst_pa, seg->dst_pa + seg->size, e0, e1))
			return -EINVAL;
	}

	ret = stage_segment(seg);
	if (ret != 0 && g_kexec.nr_pages != pages_before) {
		g_kexec.poisoned = 1;
		printk(KERN_ERR "rd08_kexec: ADD_SEGMENT failed (%d) after staging %u page(s); state poisoned until RESET\n",
		       ret, g_kexec.nr_pages - pages_before);
	}
	return ret;
}

static int stage_segment(const struct rd08_kexec_segment *seg)
{
	uint64_t off;
	uint64_t seg_end = seg->dst_pa + seg->size;

	if (g_kexec.boot_set && g_kexec.boot.range_end > g_kexec.boot.range_start) {
		if (g_kexec.min_dst_pa == 0 || g_kexec.boot.range_start < g_kexec.min_dst_pa)
			g_kexec.min_dst_pa = g_kexec.boot.range_start;
		if (g_kexec.boot.range_end > g_kexec.max_dst_pa)
			g_kexec.max_dst_pa = g_kexec.boot.range_end;
	}
	if (g_kexec.min_dst_pa == 0 || seg->dst_pa < g_kexec.min_dst_pa)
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
		/* Count before appending: a failed append may still leave a table page */
		g_kexec.nr_pages++;
		if (append_copy_entry(pa, seg->dst_pa + off, chunk) != 0)
			return -ENOMEM;
		off += chunk;
	}

	g_kexec.segments[g_kexec.nr_segments].dst_pa = seg->dst_pa;
	g_kexec.segments[g_kexec.nr_segments].size = seg->size;
	g_kexec.segments[g_kexec.nr_segments].flags = seg->flags;
	g_kexec.nr_segments++;
	return 0;
}

static void *map_mmio_page(uint64_t phys_addr)
{
	typedef void *(*ioremap_fn)(uint64_t phys_addr, size_t size, uint64_t prot);
	/* PROT_DEVICE_nGnRE = PTE_TYPE_PAGE(3) | MT_DEVICE_nGnRE(1<<2) | SH(3<<8) | AF(1<<10) | WRITE(1<<51) | PXN(1<<53) | UXN(1<<54) */
	const uint64_t prot_dev_ngnre =
		(1ULL << 0) | (1ULL << 1) | (1ULL << 2) | (3ULL << 8) |
		(1ULL << 10) | (1ULL << 51) | (1ULL << 53) | (1ULL << 54);

	if (!g_kexec.syms.__ioremap)
		return NULL;

	return ((ioremap_fn)(uintptr_t)g_kexec.syms.__ioremap)(phys_addr, PAGE_SIZE, prot_dev_ngnre);
}

static void unmap_mmio_page(void *base)
{
	if (base && g_kexec.syms.iounmap)
		((void (*)(void *))(uintptr_t)g_kexec.syms.iounmap)(base);
}

static void *map_kpss_watchdog(void)
{
	return map_mmio_page(RD08_WDT_PHYS_BASE);
}

static void unmap_kpss_watchdog(void *wdt_base)
{
	unmap_mmio_page(wdt_base);
}

/*
 * IPQ5332 EDMA global control page (0x3ab00000, verified from stock
 * qca-nss-dp.ko edma_hw_configure / edma_cleanup and /proc/iomem):
 *   +0x00: EDMA_REG_PORT_CTRL / VERSION
 *   +0x04: EDMA_REG_MAS_CTRL (0x3 = enabled, 0x0 = global master disable)
 */
#define RD08_EDMA_PHYS_BASE   0x3ab00000ULL
#define RD08_EDMA_REG_VER     0x00U
#define RD08_EDMA_REG_MAS     0x04U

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
		bark_ticks = (sec - 1U) * 32000U;
		bite_ticks = sec * 32000U;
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

/*
 * The EXEC path re-arms the WDT with the stock bark/bite so a 6.18 hang bites
 * on the same schedule stock used (0xe2900/0xea600 ~ 28.3/29.3 s). Only trust
 * those values when they are sane: a tiny bite would reset us during
 * device_shutdown() or early 6.18 boot (a reboot loop back to stock), a huge
 * one would leave a hung 6.18 sitting for minutes. Out of range -> bite=0,
 * which makes arm_kpss_watchdog_mapped() use boot.wdt_timeout_sec instead.
 */
#define RD08_WDT_TICKS_PER_SEC 32000U
#define RD08_WDT_SANE_MIN_SEC  10U
#define RD08_WDT_SANE_MAX_SEC  32U

static void sanitize_wdt_ticks(uint32_t *bark, uint32_t *bite)
{
	uint32_t b = *bite;

	if (b < RD08_WDT_SANE_MIN_SEC * RD08_WDT_TICKS_PER_SEC ||
	    b > RD08_WDT_SANE_MAX_SEC * RD08_WDT_TICKS_PER_SEC) {
		printk(KERN_WARNING "rd08_kexec: stock WDT bite=0x%x outside %u..%us; using wdt_timeout_sec=%u\n",
		       b, RD08_WDT_SANE_MIN_SEC, RD08_WDT_SANE_MAX_SEC, g_kexec.boot.wdt_timeout_sec);
		*bark = 0U;
		*bite = 0U;
		return;
	}
	if (*bark == 0U || *bark >= b) {
		printk(KERN_WARNING "rd08_kexec: stock WDT bark=0x%x not below bite=0x%x; bark=bite-1s\n", *bark, b);
		*bark = b - RD08_WDT_TICKS_PER_SEC;
	}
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

/*
 * Clean+invalidate every data/unified cache level up to LoC by set/way: the
 * same walk the trampoline runs with the MMU off. The WDT canary runs it once
 * (IRQs masked, one CPU) so a platform whose EL2 traps DC CISW shows up as a
 * canary failure here, where the kernel can still report it, instead of as a
 * silent hang inside the trampoline. Data-safe with caches on: clean happens
 * before invalidate.
 */
static void rd08_dcache_clean_inval_all_setway(void)
{
	__asm__ volatile(
		"	mrs	x0, clidr_el1\n"
		"	ubfx	x1, x0, #24, #3\n"
		"	lsl	x1, x1, #1\n"
		"	cbz	x1, 5f\n"
		"	mov	x2, xzr\n"
		"1:	add	x3, x2, x2, lsr #1\n"
		"	lsr	x4, x0, x3\n"
		"	and	x4, x4, #7\n"
		"	cmp	x4, #2\n"
		"	b.lt	4f\n"
		"	msr	csselr_el1, x2\n"
		"	isb\n"
		"	mrs	x4, ccsidr_el1\n"
		"	and	x5, x4, #7\n"
		"	add	x5, x5, #4\n"
		"	ubfx	x6, x4, #3, #10\n"
		"	clz	w7, w6\n"
		"	ubfx	x8, x4, #13, #15\n"
		"	mov	x9, x6\n"
		"2:	mov	x10, x8\n"
		"3:	lsl	x11, x9, x7\n"
		"	orr	x11, x11, x2\n"
		"	lsl	x12, x10, x5\n"
		"	orr	x11, x11, x12\n"
		"	dc	cisw, x11\n"
		"	subs	x10, x10, #1\n"
		"	b.ge	3b\n"
		"	subs	x9, x9, #1\n"
		"	b.ge	2b\n"
		"4:	add	x2, x2, #2\n"
		"	cmp	x2, x1\n"
		"	b.lt	1b\n"
		"5:	msr	csselr_el1, xzr\n"
		"	dsb	sy\n"
		"	isb\n"
		: : : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8",
		      "x9", "x10", "x11", "x12", "cc", "memory");
}

static long handle_exec(void)
{
	uint64_t mpidr, tramp_size;
	void *tramp_va = NULL, *pgd_va = NULL, *pmd_va = NULL, *wdt_base = NULL, *edma_base = NULL;
	uint64_t tramp_pa = 0, pgd_pa = 0, pmd_pa = 0;
	uint64_t *pgd, *pmd;
	uint64_t pgd_idx, pmd_idx, sect_base, sect_attr;
	uint64_t tcr, sctlr;
	int is_dry_run = (g_kexec.boot.flags & RD08_BOOT_FLAG_DRY_RUN) != 0U;
	struct rd08_kexec_trace *tr = NULL;
	uint64_t trace_pa = 0;
	struct rd08_alloc_node *n;
	typedef void (*tramp_fn_t)(uint64_t copy_table_pa, uint64_t trace_pa, uint64_t entry_pa, uint64_t dtb_pa);

	if (g_kexec.poisoned) {
		printk(KERN_ERR "rd08_kexec: refusing EXEC: a partially staged segment is in the copy table; RESET and reload\n");
		return -EINVAL;
	}
	if (g_kexec.nr_segments == 0 || !g_kexec.boot_set || !g_kexec.table_head_pa)
		return -EINVAL;
	if (!is_safe_dst_range(g_kexec.boot.entry_pa, PAGE_SIZE) ||
	    !is_safe_dst_range(g_kexec.boot.dtb_pa, PAGE_SIZE))
		return -EINVAL;
	/*
	 * device_shutdown() quiesces driver DMA (PCIe bus-master, EDMA/PPE,
	 * Wi-Fi) before the jump. Running without it AND without an explicit
	 * --skip-dev-shutdown risks a live DMA engine overwriting the staged
	 * 6.18 image, so refuse rather than silently skip.
	 */
	if (!(g_kexec.boot.flags & RD08_BOOT_FLAG_SKIP_DEV_SHUTDOWN) && !g_kexec.syms.device_shutdown) {
		printk(KERN_ERR "rd08_kexec: device_shutdown unresolved; pass --skip-dev-shutdown to override\n");
		return -ENODEV;
	}

	/* Require execution on primary CPU (affinity 0) */
	mpidr = arm64_read_mpidr_el1();
	if ((mpidr & 0xffffffULL) != 0ULL) {
		printk(KERN_ERR "rd08_kexec: must run on CPU0 (MPIDR=0x%llx)\n", (unsigned long long)mpidr);
		return -EBUSY;
	}

	/*
	 * Self-check that every secondary CPU is offline on a REAL EXEC only.
	 * Zero-downtime kmod-dry-run intentionally leaves secondary CPUs online
	 * and only pins itself to CPU0; it reports __cpu_online_mask below.
	 */
	if (!is_dry_run) {
		uint64_t online = (uint64_t)__cpu_online_mask;
		if ((online & ~1ULL) != 0ULL) {
			printk(KERN_ERR "rd08_kexec: refusing EXEC, secondary CPUs online (mask=0x%llx)\n",
			       (unsigned long long)online);
			return -EBUSY;
		}
	}

	/*
	 * The 2 MiB idmap block uses AttrIndx=4, which must be Normal WB in the
	 * live MAIR_EL1 (stock byte 4 == 0xff). If it were Device, the trampoline
	 * would execute/copy with Device semantics. Assert before committing.
	 */
	{
		uint64_t mair = arm64_read_mair_el1();
		uint8_t attr4 = (uint8_t)((mair >> 32) & 0xffULL);
		if (attr4 != 0xffU) {
			printk(KERN_ERR "rd08_kexec: unexpected MAIR AttrIndx4=0x%02x (want 0xff Normal-WB)\n", attr4);
			return -EINVAL;
		}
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

	/*
	 * The owned trace page was allocated at SET_BOOT and the loader has
	 * already put its PA into the stage-2 /memreserve/ and onto disk, so it
	 * must not move now. Refuse (before allocating anything) if it collides
	 * with the boot window or a segment.
	 */
	if (!g_kexec.trace_va || !g_kexec.trace_pa) {
		printk(KERN_ERR "rd08_kexec: no owned trace page (SET_BOOT allocates it)\n");
		return -EINVAL;
	}
	if (g_kexec.trace_pa < RD08_SAFE_RAM_START ||
	    (g_kexec.trace_pa + PAGE_SIZE) > RD08_SAFE_RAM_END) {
		printk(KERN_ERR "rd08_kexec: trace page 0x%llx outside safe RAM [0x%llx..0x%llx)\n",
		       (unsigned long long)g_kexec.trace_pa,
		       (unsigned long long)RD08_SAFE_RAM_START,
		       (unsigned long long)RD08_SAFE_RAM_END);
		return -EINVAL;
	}
	if (ranges_overlap(g_kexec.trace_pa, g_kexec.trace_pa + PAGE_SIZE,
	                   g_kexec.boot.range_start, g_kexec.boot.range_end)) {
		printk(KERN_ERR "rd08_kexec: trace page 0x%llx inside boot window; RESET and reload\n",
		       (unsigned long long)g_kexec.trace_pa);
		return -EBUSY;
	}
	{
		uint32_t i;
		for (i = 0; i < g_kexec.nr_segments; i++) {
			uint64_t s0 = g_kexec.segments[i].dst_pa;
			uint64_t s1 = s0 + g_kexec.segments[i].size;
			if (ranges_overlap(g_kexec.trace_pa, g_kexec.trace_pa + PAGE_SIZE, s0, s1)) {
				printk(KERN_ERR "rd08_kexec: trace page 0x%llx overlaps seg %u\n",
				       (unsigned long long)g_kexec.trace_pa, i);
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

	/*
	 * Place tramp_pa inside a 2 MiB-aligned safe RAM window (>= 0x57200000,
	 * < 0x7e000000) so the 2 MiB idmap block descriptor can NEVER straddle
	 * any non-2MiB-aligned TZ/firmware carveout (e.g. tzapp@0x49b00000 or
	 * rsvd1/rsvd2@0x56200000).
	 */
	tramp_va = alloc_safe_page_bounded(0x57200000ULL, RD08_SAFE_RAM_END,
	                                   g_kexec.min_dst_pa, g_kexec.max_dst_pa, &tramp_pa);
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

	if (is_dry_run) {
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

		edma_base = map_mmio_page(RD08_EDMA_PHYS_BASE);
		if (edma_base) {
			uint32_t ver = *(volatile uint32_t *)((uint8_t *)edma_base + RD08_EDMA_REG_VER);
			uint32_t mas = *(volatile uint32_t *)((uint8_t *)edma_base + RD08_EDMA_REG_MAS);
			printk(KERN_INFO "rd08_kexec: dry-run EDMA regs base=%p VER=0x%x MAS_CTRL=0x%x\n",
			       edma_base, ver, mas);
			unmap_mmio_page(edma_base);
		} else {
			printk(KERN_WARNING "rd08_kexec: dry-run EDMA ioremap failed\n");
		}

		printk(KERN_INFO "rd08_kexec: dry-run cpu_online_mask=0x%lx kexec_in_progress=0x%llx owned_trace_pa=0x%llx\n",
		       (unsigned long)__cpu_online_mask,
		       (unsigned long long)g_sym_kexec_in_progress,
		       (unsigned long long)g_kexec.trace_pa);
		free_pages((unsigned long)(uintptr_t)tramp_va, 0);
		free_pages((unsigned long)(uintptr_t)pgd_va, 0);
		free_pages((unsigned long)(uintptr_t)pmd_va, 0);
		return 0;
	}

	/*
	 * Hard hardware-WDT interlock BEFORE touching device_shutdown() or the
	 * flight recorder. This is now MANDATORY for every real EXEC (the only
	 * rollback guarantee if 6.18 hangs); it is no longer gated on PING_WDT,
	 * so a caller cannot accidentally boot without the dead-man net. The
	 * dry-run path returned above, so reaching here means a real jump.
	 */
	uint32_t orig_en = 0, orig_sts = 0, orig_bark = 0, orig_bite = 0;
	{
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
		sanitize_wdt_ticks(&orig_bark, &orig_bite);
		en_after = arm_kpss_watchdog_mapped(wdt_base, orig_en, orig_bark, orig_bite);
		if (!(en_after & 1U)) {
			printk(KERN_ERR "rd08_kexec: aborting exec because KPSS WDT failed to arm (EN=0x%x)\n", en_after);
			unmap_kpss_watchdog(wdt_base);
			free_pages((unsigned long)(uintptr_t)tramp_va, 0);
			free_pages((unsigned long)(uintptr_t)pgd_va, 0);
			free_pages((unsigned long)(uintptr_t)pmd_va, 0);
			return -EIO;
		}
		edma_base = map_mmio_page(RD08_EDMA_PHYS_BASE);
	}

	/* Use the module-owned flight-recorder page (never write unowned stock RAM) */
	tr = (struct rd08_kexec_trace *)g_kexec.trace_va;
	trace_pa = g_kexec.trace_pa;
	if (tr && trace_pa) {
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
		/* Store the unique per-EXEC attempt_id (NOT trace_pa, which the
		 * buddy allocator can reuse across attempts) so dump-log can
		 * reliably distinguish this attempt from stale RAM contents. */
		tr->canary_ts = g_kexec.boot.attempt_id;
		trace_update(tr, RD08_STAGE_EXEC_ENTER);
	}

	if (!(g_kexec.boot.flags & RD08_BOOT_FLAG_SKIP_DEV_SHUTDOWN)) {
		/*
		 * Tell stock pci_device_shutdown() this is a kexec: on Linux 5.4 it
		 * then clears PCIe bus-master (DMA) on each endpoint (QCN9274/9224),
		 * which it otherwise leaves running across a plain shutdown.
		 * (device_shutdown presence was asserted at entry.)
		 * 5.4 declares `extern bool kexec_in_progress;` -- a ONE-byte object.
		 * Store exactly one byte: a 32-bit store would clobber the three
		 * neighbouring bytes of whatever the linker placed next to it.
		 */
		if (g_sym_kexec_in_progress)
			*(volatile uint8_t *)(uintptr_t)g_sym_kexec_in_progress = 1;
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

	/*
	 * Disable IPQ5332 EDMA master DMA (EDMA_REG_MAS_CTRL = 0 at 0x3ab00004)
	 * while MMU is still on and NSS EDMA clocks are verified active, matching
	 * stock qca-nss-dp.ko edma_cleanup(). Prevents pre-posted stock RXFILL
	 * sk_buff rings from DMA-overwriting the 6.18 Image/initramfs window.
	 */
	if (edma_base) {
		*(volatile uint32_t *)((uint8_t *)edma_base + RD08_EDMA_REG_MAS) = 0U;
		dsb_sy();
	}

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
		(tr && trace_pa) ? trace_pa : 0ULL,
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
	const uint64_t ramoops_end = RD08_RAMOOPS_ADDR + RD08_RAMOOPS_SIZE;
	const uint64_t legacy_trace_end = RD08_TRACE_PHYS_ADDR + RD08_TRACE_SIZE;

	if (!req || req->size == 0 || req->size > max_len || !req->user_buf)
		return -EINVAL;
	end = req->phys_addr + req->size;
	if (end < req->phys_addr)
		return -EINVAL;
	int single_ram_page = (req->size <= PAGE_SIZE &&
	                       req->phys_addr >= RD08_RAM_BASE && end <= RD08_RAM_END &&
	                       ((req->phys_addr & ~(PAGE_SIZE - 1ULL)) == ((end - 1ULL) & ~(PAGE_SIZE - 1ULL))));
	if (!((req->phys_addr >= RD08_RAMOOPS_ADDR && end <= ramoops_end) ||
	      (req->phys_addr >= RD08_TRACE_PHYS_ADDR && end <= legacy_trace_end) ||
	      single_ram_page))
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

static inline uint64_t rd08_read_cntfrq(void)
{
	uint64_t v;
	__asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
	return v;
}

static inline uint64_t rd08_read_cntvct(void)
{
	uint64_t v;
	__asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(v) : : "memory");
	return v;
}

/*
 * WDT bite canary -- see struct rd08_kexec_wdt_canary in the uapi header.
 * Mirrors the state EXEC leaves the stock kernel in after `msr daifset`
 * (IRQs masked, single CPU, nobody petting, WDT armed with BARK = BITE - 1 s)
 * without touching device_shutdown() or any staged payload. Success = the
 * board resets and never returns here.
 */
static long handle_wdt_canary(const struct rd08_kexec_wdt_canary *req)
{
	struct rd08_kexec_trace *tr = NULL;
	uint32_t orig_en = 0, orig_sts = 0, orig_bark = 0, orig_bite = 0;
	uint32_t bite_ticks, bark_ticks, en_after;
	uint64_t mpidr, cntfrq, deadline, daif;
	void *wdt_base;

	if (!req || req->magic != RD08_WDT_CANARY_MAGIC ||
	    req->bite_sec < RD08_WDT_CANARY_MIN_SEC || req->bite_sec > RD08_WDT_CANARY_MAX_SEC)
		return -EINVAL;

	/* Require execution on primary CPU (affinity 0) */
	mpidr = arm64_read_mpidr_el1();
	if ((mpidr & 0xffffffULL) != 0ULL) {
		printk(KERN_ERR "rd08_kexec: WDT canary must run on CPU0 (MPIDR=0x%llx)\n",
		       (unsigned long long)mpidr);
		return -EBUSY;
	}

	/* A secondary CPU keeps scheduling procd, which keeps petting: no bite. */
	{
		uint64_t online = (uint64_t)__cpu_online_mask;
		if ((online & ~1ULL) != 0ULL) {
			printk(KERN_ERR "rd08_kexec: WDT canary refused, secondary CPUs online (mask=0x%llx)\n",
			       (unsigned long long)online);
			return -EBUSY;
		}
	}

	if (ensure_owned_trace_page(0, 0) != 0)
		return -ENOMEM;
	tr = (struct rd08_kexec_trace *)g_kexec.trace_va;

	cntfrq = rd08_read_cntfrq();
	if (cntfrq == 0ULL)
		return -EIO;

	wdt_base = map_kpss_watchdog();
	if (!wdt_base) {
		printk(KERN_ERR "rd08_kexec: WDT canary: KPSS WDT ioremap failed\n");
		return -ENODEV;
	}
	read_kpss_watchdog_regs(wdt_base, &orig_en, &orig_sts, &orig_bark, &orig_bite);

	bite_ticks = req->bite_sec * RD08_WDT_TICKS_PER_SEC;
	bark_ticks = (req->bite_sec - 1U) * RD08_WDT_TICKS_PER_SEC;
	printk(KERN_EMERG "rd08_kexec: WDT CANARY: masking IRQs, arming KPSS WDT bite=%us trace_pa=0x%llx (was EN=0x%x BARK=0x%x BITE=0x%x); expect reset to STOCK\n",
	       req->bite_sec, (unsigned long long)g_kexec.trace_pa, orig_en, orig_bark, orig_bite);
	printk(KERN_EMERG "rd08_kexec: WDT CANARY: first a DC CISW (set/way) probe before arming; if the log stops here, set/way traps and the trampoline cache clean would hang\n");

	__asm__ volatile("mrs %0, daif" : "=r"(daif));
	__asm__ volatile("msr daifset, #0xf" : : : "memory");
	/* Same set/way walk as the trampoline; a trap here fails before arming. */
	rd08_dcache_clean_inval_all_setway();
	en_after = arm_kpss_watchdog_mapped(wdt_base, orig_en, bark_ticks, bite_ticks);

	if (en_after & 1U) {
		/*
		 * Stamp our module-owned page ONLY AFTER IRQs are masked and
		 * the hardware WDT is confirmed armed (EN bit 0 set). This
		 * ensures a pre-arm failure or crash can never leave a false
		 * WDT_CANARY stamp in RAM.
		 */
		memset(tr, 0, sizeof(*tr));
		tr->magic = RD08_TRACE_MAGIC;
		tr->stage = RD08_STAGE_WDT_CANARY;
		tr->current_el = (uint32_t)((arm64_read_sysreg_currentel() >> 2) & 3ULL);
		tr->sctlr_el1 = arm64_read_sctlr_el1();
		tr->tcr_el1 = arm64_read_tcr_el1();
		tr->canary_ts = req->stamp;
		dsb_sy();
		inline_flush_dcache_range(tr, sizeof(*tr));
		dsb_sy();

		deadline = rd08_read_cntvct() +
			   cntfrq * (uint64_t)(req->bite_sec + RD08_WDT_CANARY_GRACE_SEC);
		while ((int64_t)(rd08_read_cntvct() - deadline) < 0)
			__asm__ volatile("yield" : : : "memory");

		/* No bite arrived: clear our owned trace stamp before returning. */
		memset(tr, 0, sizeof(*tr));
		dsb_sy();
		inline_flush_dcache_range(tr, sizeof(*tr));
		dsb_sy();
	}

	/* Still alive: the bite never came. Restore WDT registers and report it. */
	{
		volatile uint32_t *reg_rst  = (volatile uint32_t *)((uint8_t *)wdt_base + RD08_WDT_REG_RST);
		volatile uint32_t *reg_en   = (volatile uint32_t *)((uint8_t *)wdt_base + RD08_WDT_REG_EN);
		volatile uint32_t *reg_bark = (volatile uint32_t *)((uint8_t *)wdt_base + RD08_WDT_REG_BARK);
		volatile uint32_t *reg_bite = (volatile uint32_t *)((uint8_t *)wdt_base + RD08_WDT_REG_BITE);

		*reg_en = 0U;
		dsb_sy();
		*reg_rst = 1U;
		*reg_bark = orig_bark;
		*reg_bite = orig_bite;
		dsb_sy();
		*reg_en = orig_en;
		dsb_sy();
		*reg_rst = 1U;
		dsb_sy();
	}
	__asm__ volatile("msr daif, %0" : : "r"(daif) : "memory");
	unmap_kpss_watchdog(wdt_base);

	if (!(en_after & 1U)) {
		printk(KERN_ERR "rd08_kexec: WDT canary: WDT failed to arm (EN=0x%x); registers restored\n", en_after);
		return -EIO;
	}
	printk(KERN_ERR "rd08_kexec: WDT CANARY FAILED: no bite within %us -- the HW WDT rollback net is NOT effective\n",
	       req->bite_sec + RD08_WDT_CANARY_GRACE_SEC);
	return -ETIMEDOUT;
}

static int kexec_dev_open(void *inode, void *file)
{
	(void)inode;
	(void)file;
	/*
	 * Exclusive open. g_kexec staging state is unlocked; a second opener
	 * issuing mutating ioctls concurrently could corrupt it.
	 */
	if (rd08_atomic_xchg(&g_open_latch, 1) != 0)
		return -EBUSY;
	return 0;
}

static int kexec_dev_release(void *inode, void *file)
{
	(void)inode;
	(void)file;
	rd08_atomic_set_zero(&g_open_latch);
	return 0;
}

static long kexec_dev_ioctl_locked(unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case RD08_KEXEC_IOC_RESET:
		kexec_reset_state();
		return 0;

	case RD08_KEXEC_IOC_SET_SYMS: {
		struct rd08_kexec_syms syms;
		if (mi54_copy_from_user(&syms, (const void *)(uintptr_t)arg, sizeof(syms)) != 0)
			return -EFAULT;
		/*
		 * Only override a symbol the caller actually resolved. A zero means
		 * "not found in userspace kallsyms" and must NOT clobber the value
		 * the module auto-resolved at init -- otherwise a partial lookup
		 * could silently disable device_shutdown()/WDT mapping.
		 */
		if (syms.device_shutdown)   g_kexec.syms.device_shutdown = syms.device_shutdown;
		if (syms.syscore_shutdown)  g_kexec.syms.syscore_shutdown = syms.syscore_shutdown;
		if (syms.gic_cpu_if_down)   g_kexec.syms.gic_cpu_if_down = syms.gic_cpu_if_down;
		if (syms.flush_dcache_area) g_kexec.syms.flush_dcache_area = syms.flush_dcache_area;
		if (syms.smp_send_stop)     g_kexec.syms.smp_send_stop = syms.smp_send_stop;
		if (syms.__ioremap)         g_kexec.syms.__ioremap = syms.__ioremap;
		if (syms.iounmap)           g_kexec.syms.iounmap = syms.iounmap;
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
		/*
		 * Staged source pages were allocated outside the boot window that was
		 * current at the time. A new window could cover them, and the
		 * trampoline would then overwrite source pages before reading them.
		 */
		if (g_kexec.nr_pages || g_kexec.poisoned) {
			printk(KERN_ERR "rd08_kexec: SET_BOOT after segments were staged; RESET first\n");
			return -EBUSY;
		}
		g_kexec.boot = boot;
		g_kexec.boot_set = 1;
		if (boot.range_end > boot.range_start) {
			g_kexec.min_dst_pa = boot.range_start;
			g_kexec.max_dst_pa = boot.range_end;
		}
		if (ensure_owned_trace_page(g_kexec.min_dst_pa, g_kexec.max_dst_pa) != 0) {
			g_kexec.boot_set = 0;
			return -ENOMEM;
		}
		return 0;
	}

	case RD08_KEXEC_IOC_STATUS: {
		struct rd08_kexec_status st;
		memset(&st, 0, sizeof(st));
		st.nr_segments = g_kexec.nr_segments;
		st.nr_pages = g_kexec.nr_pages;
		st.current_el = (uint32_t)((arm64_read_sysreg_currentel() >> 2) & 3ULL);
		/* A real EXEC always arms the HW WDT now; report readiness rather than the (legacy) flag. */
		st.wdt_armed = (g_kexec.boot_set && g_kexec.syms.__ioremap) ? 1U : 0U;
		st.trace_pa = g_kexec.trace_pa;
		if (mi54_copy_to_user((void *)(uintptr_t)arg, &st, sizeof(st)) != 0)
			return -EFAULT;
		return 0;
	}

	case RD08_KEXEC_IOC_ALLOC_TRACE: {
		int rc = ensure_owned_trace_page(g_kexec.min_dst_pa, g_kexec.max_dst_pa);
		if (rc != 0)
			return rc;
		if (mi54_copy_to_user((void *)(uintptr_t)arg, &g_kexec.trace_pa, sizeof(g_kexec.trace_pa)) != 0)
			return -EFAULT;
		return 0;
	}

	case RD08_KEXEC_IOC_EXEC:
		return handle_exec();

	case RD08_KEXEC_IOC_WDT_CANARY: {
		struct rd08_kexec_wdt_canary req;
		if (mi54_copy_from_user(&req, (const void *)(uintptr_t)arg, sizeof(req)) != 0)
			return -EFAULT;
		return handle_wdt_canary(&req);
	}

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

static long kexec_dev_ioctl(void *file, unsigned int cmd, unsigned long arg)
{
	long rc;

	(void)file;
	if (rd08_atomic_xchg(&g_ioctl_latch, 1) != 0)
		return -EBUSY;
	rc = kexec_dev_ioctl_locked(cmd, arg);
	rd08_atomic_set_zero(&g_ioctl_latch);
	return rc;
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

	/* Optional data symbol (not compiled when CONFIG_KEXEC_CORE=n). */
	g_sym_kexec_in_progress = kallsyms_lookup_name("kexec_in_progress");
	printk(KERN_INFO "rd08_kexec: cpu_online_mask=0x%lx kexec_in_progress=0x%llx\n",
	       (unsigned long)__cpu_online_mask,
	       (unsigned long long)g_sym_kexec_in_progress);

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
