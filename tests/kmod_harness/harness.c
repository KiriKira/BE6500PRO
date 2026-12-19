/*
 * Userspace harness for the staging/state logic of kmod/rd08_kexec.c.
 *
 * Build (aarch64, static) and run under qemu-aarch64; see
 * tests/test_kmod_state.py. The mock ABI header must come first: it takes the
 * real header's include guard so the module source compiles unchanged.
 *
 * Only the pure-software paths are driven: SET_BOOT / ADD_SEGMENT / RESET /
 * STATUS, the EXEC refusal guards, and sanitize_wdt_ticks(). Nothing reaches
 * the WDT, the trampoline or a cache-maintenance instruction.
 */
#include "mi54_mod_abi.h"
#include <stdarg.h>
#include "../../kmod/rd08_kexec.c"

#define FAKE_PA_BASE 0x56400000ULL
#define MAX_PAGES    4096

static struct { void *va; uint64_t pa; } g_pages[MAX_PAGES];
static int g_next_page;
static long g_live_pages;
static long g_live_kmalloc;
static int g_bad_pa_left;          /* next N pages get a PA inside g_bad_pa */
static uint64_t g_bad_pa;
static int g_copy_calls;
static int g_copy_fail_at = -1;    /* fail the Nth (0-based) copy_from_user */
static char g_last_log[512];
static int g_failures;
volatile unsigned long __cpu_online_mask = 1UL;
/*
 * EXEC / dry-run copies the trampoline into a staged page. One asm block
 * defines both labels so their difference is a real size (two separate C
 * arrays would make end - start undefined).
 */
__asm__(".section .rodata\n"
        ".global rd08_arm64_trampoline_start\n"
        "rd08_arm64_trampoline_start:\n"
        ".space 256\n"
        ".global rd08_arm64_trampoline_end\n"
        "rd08_arm64_trampoline_end:\n"
        ".previous\n");

int printk(const char *fmt, ...)
{
	va_list ap;
	const char *f = fmt;

	if (f[0] == '\001' && f[1])
		f += 2;
	va_start(ap, fmt);
	vsnprintf(g_last_log, sizeof(g_last_log), f, ap);
	va_end(ap);
	fprintf(stderr, "  printk: %s", g_last_log);
	return 0;
}

void *__kmalloc(size_t size, gfp_t flags)
{
	(void)flags;
	g_live_kmalloc++;
	return malloc(size);
}

void kfree(const void *objp)
{
	if (objp)
		g_live_kmalloc--;
	free((void *)objp);
}

unsigned long __get_free_pages(gfp_t gfp_mask, unsigned int order)
{
	void *p;
	uint64_t pa;

	(void)gfp_mask;
	if (order != 0 || g_next_page >= MAX_PAGES)
		return 0;
	p = aligned_alloc(PAGE_SIZE, PAGE_SIZE);
	if (!p)
		return 0;
	if (g_bad_pa_left > 0) {
		g_bad_pa_left--;
		pa = g_bad_pa;
	} else {
		pa = FAKE_PA_BASE + (uint64_t)g_next_page * PAGE_SIZE;
	}
	g_pages[g_next_page].va = p;
	g_pages[g_next_page].pa = pa;
	g_next_page++;
	g_live_pages++;
	return (unsigned long)(uintptr_t)p;
}

void free_pages(unsigned long addr, unsigned int order)
{
	int i;

	(void)order;
	for (i = 0; i < g_next_page; i++) {
		if (g_pages[i].va == (void *)(uintptr_t)addr) {
			g_pages[i].va = NULL;
			g_live_pages--;
			free((void *)(uintptr_t)addr);
			return;
		}
	}
	fprintf(stderr, "FATAL: free_pages(%#lx) of an unknown page\n", addr);
	exit(2);
}

uint64_t harness_va_to_pa(const void *va)
{
	uintptr_t base = (uintptr_t)va & ~(uintptr_t)(PAGE_SIZE - 1);
	int i;

	for (i = 0; i < g_next_page; i++)
		if ((uintptr_t)g_pages[i].va == base)
			return g_pages[i].pa + ((uintptr_t)va - base);
	return 0;
}

unsigned long harness_copy_from_user(void *to, const void *from, unsigned long n)
{
	if (g_copy_calls++ == g_copy_fail_at)
		return n;
	memcpy(to, from, n);
	return 0;
}

int misc_register(struct mi54_miscdevice *misc) { (void)misc; return 0; }
void misc_deregister(struct mi54_miscdevice *misc) { (void)misc; }
unsigned long kallsyms_lookup_name(const char *name) { (void)name; return 0; }

#define CHECK(cond, ...) do { \
	if (cond) { printf("ok   - " __VA_ARGS__); printf("\n"); } \
	else { printf("FAIL - " __VA_ARGS__); printf("  (line %d)\n", __LINE__); g_failures++; } \
} while (0)

#define WIN_START 0x60000000ULL
#define WIN_END   0x64000000ULL

static uint8_t g_payload[5 * 4096 + 123];

static long ioc(unsigned int cmd, const void *arg)
{
	/* ioctl args arrive as user pointers; the fake copy_from_user is memcpy */
	g_copy_calls = 0;
	return kexec_dev_ioctl(NULL, cmd, (unsigned long)(uintptr_t)arg);
}

static long set_boot(void)
{
	struct rd08_kexec_boot b;

	memset(&b, 0, sizeof(b));
	b.entry_pa = WIN_START;
	b.dtb_pa = WIN_START + 0x2000000ULL;
	b.range_start = WIN_START;
	b.range_end = WIN_END;
	b.wdt_timeout_sec = 20;
	b.attempt_id = 0x1122334455667788ULL;
	return ioc(RD08_KEXEC_IOC_SET_BOOT, &b);
}

static long add_seg(uint64_t dst, uint64_t size, int fail_copy_at)
{
	struct rd08_kexec_segment s;
	long r;

	memset(&s, 0, sizeof(s));
	s.dst_pa = dst;
	s.size = size;
	s.user_buf = (uint64_t)(uintptr_t)g_payload;
	/* call 0 copies the ioctl struct itself; page copies start at call 1 */
	g_copy_fail_at = fail_copy_at < 0 ? -1 : fail_copy_at + 1;
	r = ioc(RD08_KEXEC_IOC_ADD_SEGMENT, &s);
	g_copy_fail_at = -1;
	return r;
}

static void check_wdt_sanitize(void)
{
	uint32_t bark, bite;

	bark = 0xe2900; bite = 0xea600;
	sanitize_wdt_ticks(&bark, &bite);
	CHECK(bark == 0xe2900 && bite == 0xea600, "stock bark/bite 0xe2900/0xea600 kept");

	bark = 0; bite = 0;
	sanitize_wdt_ticks(&bark, &bite);
	CHECK(bark == 0 && bite == 0, "bite=0 -> fallback to wdt_timeout_sec");

	bark = 4 * 32000; bite = 5 * 32000;
	sanitize_wdt_ticks(&bark, &bite);
	CHECK(bark == 0 && bite == 0, "5 s bite (too short) -> fallback");

	bark = 39 * 32000; bite = 40 * 32000;
	sanitize_wdt_ticks(&bark, &bite);
	CHECK(bark == 0 && bite == 0, "40 s bite (too long) -> fallback");

	bark = 0xea600; bite = 0xea600;
	sanitize_wdt_ticks(&bark, &bite);
	CHECK(bark == 0xea600 - 32000 && bite == 0xea600, "bark >= bite -> bark = bite - 1 s");

	bark = 0; bite = 20 * 32000;
	sanitize_wdt_ticks(&bark, &bite);
	CHECK(bark == 19 * 32000 && bite == 20 * 32000, "bark=0 -> bark = bite - 1 s");
}

int main(void)
{
	struct rd08_kexec_status st;
	uint32_t i;

	for (i = 0; i < sizeof(g_payload); i++)
		g_payload[i] = (uint8_t)(i * 7u + 3u);

	CHECK(harness_mod_init() == 0, "module init");

	/* --- ordering and alignment guards --- */
	CHECK(add_seg(WIN_START, 4096, -1) == -EINVAL, "ADD_SEGMENT before SET_BOOT refused");
	CHECK(set_boot() == 0, "SET_BOOT");
	CHECK(add_seg(WIN_START + 4, 4096, -1) == -EINVAL, "misaligned dst (+4) refused");
	CHECK(add_seg(WIN_START + 1, 4096, -1) == -EINVAL, "misaligned dst (+1) refused");
	CHECK(g_kexec.nr_pages == 0 && !g_kexec.poisoned, "rejected segments staged nothing, not poisoned");

	/* --- a good segment, and a bad PA the allocator must skip --- */
	g_bad_pa = WIN_START + 0x100000ULL;
	g_bad_pa_left = 2;
	CHECK(add_seg(WIN_START, 3 * 4096, -1) == 0, "3-page segment staged");
	CHECK(g_kexec.nr_pages == 3 && g_kexec.nr_segments == 1, "nr_pages=3 nr_segments=1");
	CHECK(g_bad_pa_left == 0 && g_kexec.reject_pages != NULL, "pages with a PA inside the boot window were rejected");
	{
		struct rd08_alloc_node *n;
		int inside = 0;
		for (n = g_kexec.payload_pages; n; n = n->next)
			if (n->pa >= WIN_START && n->pa < WIN_END)
				inside++;
		CHECK(inside == 0, "no staged source page lies inside the boot window");
	}
	CHECK(add_seg(WIN_START + 0x2000008ULL, 100, -1) == 0, "8-byte aligned (not page aligned) dst accepted");
	CHECK(set_boot() == -EBUSY, "SET_BOOT after staging refused (-EBUSY)");

	/* --- partial failure poisons --- */
	CHECK(add_seg(WIN_START + 0x1000000ULL, 3 * 4096, 1) == -EFAULT, "copy fault on page 2 of 3 -> -EFAULT");
	CHECK(g_kexec.poisoned == 1, "partial ADD_SEGMENT poisons the state");
	CHECK(g_kexec.nr_segments == 2, "failed segment not recorded");
	CHECK(add_seg(WIN_START + 0x3000000ULL, 4096, -1) == -EINVAL, "ADD_SEGMENT refused while poisoned");
	CHECK(ioc(RD08_KEXEC_IOC_EXEC, NULL) == -EINVAL, "EXEC refused while poisoned");
	CHECK(strstr(g_last_log, "partially staged") != NULL, "EXEC refusal says why");

	/* --- RESET clears everything and frees all memory --- */
	CHECK(ioc(RD08_KEXEC_IOC_RESET, NULL) == 0, "RESET");
	CHECK(!g_kexec.poisoned && g_kexec.nr_pages == 0 && g_kexec.nr_segments == 0 && !g_kexec.boot_set,
	      "RESET clears poison, pages, segments and boot");
	CHECK(g_live_pages == 0 && g_live_kmalloc == 0, "RESET freed every page and node (pages=%ld nodes=%ld)",
	      g_live_pages, g_live_kmalloc);

	/* --- failure on the FIRST page stages nothing -> no poison --- */
	CHECK(set_boot() == 0, "SET_BOOT after RESET");
	CHECK(add_seg(WIN_START, 2 * 4096, 0) == -EFAULT, "copy fault on page 1 -> -EFAULT");
	CHECK(!g_kexec.poisoned && g_kexec.nr_pages == 0, "nothing staged -> not poisoned");
	CHECK(add_seg(WIN_START, sizeof(g_payload), -1) == 0, "retry after a clean failure works");
	{
		/* the copy table must describe exactly the payload, chunk by chunk */
		struct rd08_copy_entry *t = NULL;
		struct rd08_alloc_node *n;
		uint64_t covered = 0;
		int ok = 1;
		for (n = g_kexec.table_pages; n; n = n->next)
			if (n->pa == g_kexec.table_head_pa)
				t = (struct rd08_copy_entry *)n->va;
		for (i = 0; t && t[i].len; i++) {
			void *src = NULL;
			struct rd08_alloc_node *p;
			for (p = g_kexec.payload_pages; p; p = p->next)
				if (p->pa == t[i].src_pa)
					src = p->va;
			if (!src || t[i].dst_pa != WIN_START + covered ||
			    memcmp(src, g_payload + covered, t[i].len) != 0)
				ok = 0;
			covered += t[i].len;
		}
		CHECK(t && ok && covered == sizeof(g_payload), "copy table maps the payload exactly (%llu bytes)",
		      (unsigned long long)covered);
	}
	memset(&st, 0, sizeof(st));
	CHECK(ioc(RD08_KEXEC_IOC_STATUS, &st) == 0 && st.nr_segments == 1 && st.nr_pages == 6 && st.trace_pa != 0,
	      "STATUS reports 1 segment / 6 pages + owned trace_pa=0x%llx", (unsigned long long)st.trace_pa);
	CHECK(g_kexec.boot.attempt_id == 0x1122334455667788ULL,
	      "SET_BOOT preserved unique attempt_id=0x%016llx",
	      (unsigned long long)g_kexec.boot.attempt_id);

	/* --- GPT Residual #1: concurrent ioctl on same fd serialized via g_ioctl_latch --- */
	g_ioctl_latch = 1;
	CHECK(ioc(RD08_KEXEC_IOC_STATUS, &st) == -EBUSY, "concurrent ioctl refused with -EBUSY while latch held");
	g_ioctl_latch = 0;
	CHECK(ioc(RD08_KEXEC_IOC_STATUS, &st) == 0, "ioctl succeeds again once latch is released");

	/* --- GPT #2: kmod-dry-run must succeed with secondary CPUs online; real EXEC & WDT canary must refuse --- */
	__cpu_online_mask = 0xfUL;
	g_kexec.boot.flags |= RD08_BOOT_FLAG_SKIP_DEV_SHUTDOWN;
	CHECK(ioc(RD08_KEXEC_IOC_EXEC, NULL) == -EBUSY, "real EXEC refuses secondary CPUs online (-EBUSY)");
	g_kexec.boot.flags |= RD08_BOOT_FLAG_DRY_RUN;
	CHECK(ioc(RD08_KEXEC_IOC_EXEC, NULL) == 0, "DRY_RUN succeeds with 4 CPUs online");
	{
		struct rd08_kexec_wdt_canary wc;
		memset(&wc, 0, sizeof(wc));
		wc.magic = RD08_WDT_CANARY_MAGIC;
		wc.bite_sec = 10;
		wc.stamp = 12345;
		CHECK(ioc(RD08_KEXEC_IOC_WDT_CANARY, &wc) == -EBUSY, "WDT_CANARY refuses secondary CPUs online (-EBUSY)");
	}
	__cpu_online_mask = 1UL;

	/* --- New-5 & PR3-r2 P2 #2: trace page must skip Stage-2 firmware zone (e.g. 0x4d400000 in Q6) --- */
	CHECK(ioc(RD08_KEXEC_IOC_RESET, NULL) == 0, "RESET for min_dst_pa and trace safe-range check");
	{
		uint64_t tpa = 0;
		g_bad_pa = 0x4d400000ULL;
		g_bad_pa_left = 2;
		CHECK(ioc(RD08_KEXEC_IOC_ALLOC_TRACE, &tpa) == 0 &&
		      tpa >= RD08_SAFE_RAM_START && (tpa + PAGE_SIZE) <= RD08_SAFE_RAM_END &&
		      g_bad_pa_left == 0,
		      "ALLOC_TRACE skipped 0x4d400000 (Stage-2 Q6 overlap) and returned safe PA 0x%llx",
		      (unsigned long long)tpa);
	}
	CHECK(set_boot() == 0, "SET_BOOT for min_dst_pa check");
	CHECK(add_seg(WIN_START + 0x2000000ULL, 4096, -1) == 0, "stage DTB segment above boot.range_start first");
	CHECK(g_kexec.min_dst_pa == WIN_START, "min_dst_pa stays anchored at boot.range_start");

	check_wdt_sanitize();

	harness_mod_exit();
	CHECK(g_live_pages == 0 && g_live_kmalloc == 0, "module exit frees everything");

	if (g_failures) {
		printf("%d kmod state check(s) FAILED\n", g_failures);
		return 1;
	}
	printf("kmod state checks passed\n");
	return 0;
}
