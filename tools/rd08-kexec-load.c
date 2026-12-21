#define _GNU_SOURCE
#include "../include/rd08_kexec_uapi.h"
#include "fdt_patch.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/watchdog.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define ARM64_IMAGE_MAGIC 0x644d5241U /* "ARM\x64" LE */
#define ALIGN_UP(x, a)    (((x) + ((a) - 1ULL)) & ~((a) - 1ULL))
/* Growth of the stage-2 DTB when the owned trace page is added to /memreserve/
 * after SET_BOOT: one 16-byte (addr, size) pair, rounded up for section padding. */
#define RD08_DTB_TRACE_SLACK 64ULL

struct arm64_image_header {
	uint32_t code0;
	uint32_t code1;
	uint64_t text_offset;
	uint64_t image_size;
	uint64_t flags;
	uint64_t res2;
	uint64_t res3;
	uint64_t res4;
	uint32_t magic;
	uint32_t res5;
};

struct mem_range {
	uint64_t start;
	uint64_t end; /* inclusive */
};

static int read_entire_file(const char *path, uint8_t **out_buf, size_t *out_len)
{
	int fd = open(path, O_RDONLY);
	struct stat st;
	uint8_t *buf;
	size_t off = 0;

	if (fd < 0)
		return -errno;
	if (fstat(fd, &st) != 0 || st.st_size <= 0) {
		int err = errno ? -errno : -EINVAL;
		close(fd);
		return err;
	}
	buf = malloc((size_t)st.st_size);
	if (!buf) {
		close(fd);
		return -ENOMEM;
	}
	while (off < (size_t)st.st_size) {
		ssize_t n = read(fd, buf + off, (size_t)st.st_size - off);
		if (n < 0) {
			if (errno == EINTR) continue;
			int err = -errno;
			free(buf);
			close(fd);
			return err;
		}
		if (n == 0)
			break;
		off += (size_t)n;
	}
	close(fd);
	if (off != (size_t)st.st_size) {
		free(buf);
		return -EIO;
	}
	*out_buf = buf;
	*out_len = off;
	return 0;
}

static int parse_iomem(const char *path,
                       struct mem_range *ram, size_t *n_ram,
                       struct mem_range *rsv, size_t *n_rsv, size_t max_n)
{
	FILE *fp = fopen(path, "r");
	char line[512];
	int in_sysram = 0;

	if (!fp)
		return -errno;

	*n_ram = 0;
	*n_rsv = 0;

	while (fgets(line, sizeof(line), fp)) {
		uint64_t s = 0, e = 0;
		char *colon = strchr(line, ':');
		int indented = (line[0] == ' ' || line[0] == '\t');
		if (!colon)
			continue;
		if (sscanf(line, " %llx-%llx", (unsigned long long *)&s, (unsigned long long *)&e) != 2)
			continue;

		if (!indented) {
			in_sysram = (strstr(colon + 1, "System RAM") != NULL);
			if (in_sysram && *n_ram < max_n) {
				ram[*n_ram].start = s;
				ram[*n_ram].end = e;
				(*n_ram)++;
			}
		} else if (in_sysram) {
			if (strstr(colon + 1, "reserved") && *n_rsv < max_n) {
				rsv[*n_rsv].start = s;
				rsv[*n_rsv].end = e;
				(*n_rsv)++;
			}
		}
	}
	fclose(fp);
	return (*n_ram > 0) ? 0 : -EINVAL;
}

static int validate_pa_range(const char *label, uint64_t pa, uint64_t size,
                             const struct mem_range *ram, size_t n_ram,
                             const struct mem_range *rsv, size_t n_rsv)
{
	uint64_t end;
	size_t i;
	int inside_ram = 0;

	if (size == 0)
		return 0;
	end = pa + size - 1ULL;
	if (end < pa) {
		fprintf(stderr, "ERROR: %s range overflow\n", label);
		return -EINVAL;
	}
	if (pa < RD08_SAFE_RAM_START || (pa + size) > RD08_SAFE_RAM_END) {
		fprintf(stderr, "ERROR: %s [0x%llx..0x%llx) outside safe RD08 RAM [0x%llx..0x%llx)\n",
		        label, (unsigned long long)pa, (unsigned long long)(pa + size),
		        (unsigned long long)RD08_SAFE_RAM_START, (unsigned long long)RD08_SAFE_RAM_END);
		return -EINVAL;
	}
	if (pa < (RD08_RAMOOPS_ADDR + RD08_RAMOOPS_SIZE) && (pa + size) > RD08_RAMOOPS_ADDR) {
		fprintf(stderr, "ERROR: %s overlaps ramoops@0x%llx\n", label, (unsigned long long)RD08_RAMOOPS_ADDR);
		return -EINVAL;
	}
	for (i = 0; i < n_ram; i++) {
		if (pa >= ram[i].start && end <= ram[i].end) {
			inside_ram = 1;
			break;
		}
	}
	if (!inside_ram) {
		fprintf(stderr, "ERROR: %s [0x%llx..0x%llx] not inside any /proc/iomem System RAM span\n",
		        label, (unsigned long long)pa, (unsigned long long)end);
		return -EINVAL;
	}
	for (i = 0; i < n_rsv; i++) {
		if (pa <= rsv[i].end && end >= rsv[i].start) {
			fprintf(stderr, "ERROR: %s [0x%llx..0x%llx] overlaps reserved region [0x%llx..0x%llx]\n",
			        label, (unsigned long long)pa, (unsigned long long)end,
			        (unsigned long long)rsv[i].start, (unsigned long long)rsv[i].end);
			return -EINVAL;
		}
	}
	return 0;
}

/*
 * Active stock (Linux 5.4) firmware/TZ-owned fixed no-map regions verified from
 * /sys/firmware/fdt (docs/REVIEW2_FOLLOWUP_EVIDENCE.md §1) that the stage-2
 * (6.18) DTB MUST keep as `no-map` (non-reusable) so 6.18 never allocates or
 * speculatively maps into TEE / SMEM / WCSS / QCN9224 memory.
 *
 * Excluded intentionally (verified in stock FDT):
 *   - qcn9224_pcie0@4ec00000 (0x03200000 = 50 MiB): status="disabled" in stock FDT
 *   - dma_pool1@1: size-only (0x900000), no fixed `reg` in stock FDT
 *   - Stage-1 flight recorder: dynamically allocated owned page added to /memreserve/
 */
struct req_reserved {
	const char *name;
	uint64_t start;
	uint64_t size;
	int require_nomap; /* 1 = must be covered by non-reusable `no-map` /reserved-memory */
};

static const struct req_reserved g_required_reserved[] = {
	{ "tzapp",          0x49b00000ULL, 0x00600000ULL, 1 },
	{ "bootloader",     0x4a100000ULL, 0x00400000ULL, 1 },
	{ "sbl",            0x4a500000ULL, 0x00100000ULL, 1 },
	{ "tz",             0x4a600000ULL, 0x00200000ULL, 1 },
	{ "smem",           0x4a800000ULL, 0x00100000ULL, 1 },
	{ "q6/wcss",        0x4a900000ULL, 0x02a00000ULL, 1 }, /* stock WCNSS..caldb; 6.18 wcss@4a900000 covers */
	{ "mlo_global",     0x4db00000ULL, 0x01100000ULL, 1 },
	{ "qcn9224_pcie1",  0x51e00000ULL, 0x03200000ULL, 1 }, /* 50 MiB active QCN9224 on pcie1 */
	{ "rsvd_vendor",    0x56200000ULL, 0x00100000ULL, 1 },
	{ "ramoops",        RD08_RAMOOPS_ADDR, RD08_RAMOOPS_SIZE, 1 },
};

static size_t merge_spans(uint64_t *rs, uint64_t *rsz, size_t nr, uint64_t *ms, uint64_t *me)
{
	size_t i, j, nm = 0;

	/* Insertion sort by start address (nr <= 256). */
	for (i = 1; i < nr; i++) {
		uint64_t a = rs[i], b = rsz[i];
		for (j = i; j > 0 && rs[j - 1] > a; j--) {
			rs[j] = rs[j - 1];
			rsz[j] = rsz[j - 1];
		}
		rs[j] = a;
		rsz[j] = b;
	}
	for (i = 0; i < nr; i++) {
		uint64_t s0 = rs[i];
		uint64_t e0 = rs[i] + rsz[i];
		if (e0 < s0)
			e0 = UINT64_MAX;
		if (nm > 0 && s0 <= me[nm - 1]) {
			if (e0 > me[nm - 1])
				me[nm - 1] = e0;
		} else {
			ms[nm] = s0;
			me[nm] = e0;
			nm++;
		}
	}
	return nm;
}

static int span_covers(const uint64_t *ms, const uint64_t *me, size_t nm, uint64_t qs, uint64_t qe)
{
	size_t j;
	for (j = 0; j < nm; j++) {
		if (ms[j] <= qs && me[j] >= qe)
			return 1;
	}
	return 0;
}

/*
 * Verify every required active stock no-map range is covered by non-reusable
 * `no-map` /reserved-memory spans in the stage-2 DTB (merging adjacent/overlapping
 * spans first). Regions lacking `no-map`, marked `reusable`, or only in /memreserve
 * are rejected for require_nomap entries.
 */
static int verify_stage2_reserved(const uint8_t *dtb, size_t len)
{
	static uint64_t rs[256], rsz[256];
	static uint32_t rfl[256];
	static uint64_t nm_s[256], nm_sz[256], all_s[256], all_sz[256];
	static uint64_t nm_ms[256], nm_me[256], all_ms[256], all_me[256];
	size_t nr = 0, n_nm = 0, n_all = 0, nm_cnt = 0, all_cnt = 0, i;
	size_t n_req = sizeof(g_required_reserved) / sizeof(g_required_reserved[0]);
	int unprotected = 0;

	if (fdt_collect_reserved_ex(dtb, len, rs, rsz, rfl, 256, &nr) != 0) {
		fprintf(stderr, "ERROR: could not parse reserved-memory from stage-2 DTB\n");
		return -1;
	}

	for (i = 0; i < nr; i++) {
		if (rfl[i] & FDT_RSV_REUSABLE)
			continue; /* reusable (CMA) is NOT fixed no-map protection */
		all_s[n_all] = rs[i];
		all_sz[n_all] = rsz[i];
		n_all++;
		if (rfl[i] & FDT_RSV_NO_MAP) {
			nm_s[n_nm] = rs[i];
			nm_sz[n_nm] = rsz[i];
			n_nm++;
		}
	}

	nm_cnt = merge_spans(nm_s, nm_sz, n_nm, nm_ms, nm_me);
	all_cnt = merge_spans(all_s, all_sz, n_all, all_ms, all_me);

	for (i = 0; i < n_req; i++) {
		uint64_t qs = g_required_reserved[i].start;
		uint64_t qe = qs + g_required_reserved[i].size;
		int ok = g_required_reserved[i].require_nomap
			? span_covers(nm_ms, nm_me, nm_cnt, qs, qe)
			: span_covers(all_ms, all_me, all_cnt, qs, qe);
		if (!ok) {
			if (g_required_reserved[i].require_nomap &&
			    span_covers(all_ms, all_me, all_cnt, qs, qe)) {
				fprintf(stderr,
				        "ERROR: stage-2 DTB reserves '%s' [0x%llx..0x%llx) WITHOUT `no-map` (linear map still exposes TZ/FW memory)\n",
				        g_required_reserved[i].name,
				        (unsigned long long)qs, (unsigned long long)qe);
			} else {
				fprintf(stderr,
				        "ERROR: stage-2 DTB does NOT reserve stock no-map region '%s' [0x%llx..0x%llx)\n",
				        g_required_reserved[i].name,
				        (unsigned long long)qs, (unsigned long long)qe);
			}
			unprotected++;
		}
	}

	if (unprotected == 0)
		printf("  reserved: all %zu active stock firmware/TZ no-map regions protected in stage-2 DTB (%zu DTB entries, %zu no-map spans)\n",
		       n_req, nr, nm_cnt);
	return unprotected;
}

/*
 * Verify that the dynamically allocated Stage-1 trace page does NOT overlap
 * ANY active reserved region in the Stage-2 DTB (/reserved-memory or
 * /memreserve/, regardless of no-map/reusable). Adding /memreserve/ on top of
 * a Stage-2 firmware/remoteproc region (e.g. q6_region/wcss) does not stop
 * firmware DMA from overwriting the trace page.
 */
static int verify_trace_not_reserved(const uint8_t *dtb, size_t len,
                                     uint64_t trace_pa, uint64_t trace_size)
{
	static uint64_t rs[256], rsz[256];
	static uint32_t rfl[256];
	size_t nr = 0, i;
	uint64_t trace_end = trace_pa + trace_size;

	if (trace_size == 0 || trace_end < trace_pa) {
		fprintf(stderr, "ERROR: invalid trace range [0x%llx..+0x%llx)\n",
		        (unsigned long long)trace_pa, (unsigned long long)trace_size);
		return -EINVAL;
	}
	if (fdt_collect_reserved_ex(dtb, len, rs, rsz, rfl, 256, &nr) != 0) {
		fprintf(stderr, "ERROR: could not parse reserved regions from stage-2 DTB for trace conflict check\n");
		return -EINVAL;
	}
	for (i = 0; i < nr; i++) {
		uint64_t r_start = rs[i];
		uint64_t r_end = rs[i] + rsz[i];
		if (r_end < r_start)
			r_end = UINT64_MAX;
		if (trace_pa < r_end && trace_end > r_start) {
			fprintf(stderr,
			        "ERROR: owned trace PA [0x%llx..0x%llx) overlaps stage-2 DTB reserved region [0x%llx..0x%llx) (flags=0x%x)\n",
			        (unsigned long long)trace_pa, (unsigned long long)trace_end,
			        (unsigned long long)r_start, (unsigned long long)r_end,
			        rfl[i]);
			return -EINVAL;
		}
	}
	return 0;
}

static uint64_t lookup_kallsyms(const char *path, const char *sym_name)
{
	FILE *fp = fopen(path, "r");
	char line[512];
	uint64_t addr = 0;

	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp)) {
		uint64_t a = 0;
		char type = 0;
		char name[256] = {0};
		if (sscanf(line, "%llx %c %255s", (unsigned long long *)&a, &type, name) == 3) {
			if (strcmp(name, sym_name) == 0) {
				addr = a;
				break;
			}
		}
	}
	fclose(fp);
	return addr;
}

static int pin_cpu0_only(void)
{
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(0, &set);
	if (sched_setaffinity(0, sizeof(set), &set) != 0) {
		perror("sched_setaffinity(CPU0)");
		return -1;
	}
	return 0;
}

static int ensure_single_cpu0(void)
{
	FILE *fp;
	char buf[64] = {0};
	int cpu;

	for (cpu = 1; cpu < 8; cpu++) {
		char p[128];
		int fd;
		snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpu%d/online", cpu);
		fd = open(p, O_WRONLY);
		if (fd >= 0) {
			ssize_t w = write(fd, "0", 1);
			(void)w;
			close(fd);
		}
	}

	fp = fopen("/sys/devices/system/cpu/online", "r");
	if (!fp) {
		perror("fopen(/sys/devices/system/cpu/online)");
		return -1;
	}
	if (!fgets(buf, sizeof(buf), fp)) {
		fclose(fp);
		return -1;
	}
	fclose(fp);

	buf[strcspn(buf, "\r\n")] = '\0';
	if (strcmp(buf, "0") != 0) {
		fprintf(stderr, "ERROR: secondary CPUs still online ('%s')\n", buf);
		return -1;
	}

	return pin_cpu0_only();
}

static void reonline_secondary_cpus(void)
{
	int cpu;

	for (cpu = 1; cpu < 8; cpu++) {
		char p[128];
		int fd;
		snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpu%d/online", cpu);
		fd = open(p, O_WRONLY);
		if (fd >= 0) {
			ssize_t w = write(fd, "1", 1);
			(void)w;
			close(fd);
		}
	}
}

static int validate_dtb_layout(const char *label,
                               uint64_t dtb_pa, uint64_t dtb_size,
                               uint64_t kernel_load_pa, uint64_t kernel_mem_sz,
                               int has_initrd, uint64_t initrd_pa, uint64_t initrd_len,
                               const struct mem_range *ram, size_t n_ram,
                               const struct mem_range *rsv, size_t n_rsv)
{
	if (validate_pa_range(label, dtb_pa, dtb_size, ram, n_ram, rsv, n_rsv) != 0)
		return -EINVAL;
	if (dtb_pa < kernel_load_pa + kernel_mem_sz && dtb_pa + dtb_size > kernel_load_pa) {
		fprintf(stderr, "ERROR: %s [0x%llx..0x%llx) overlaps kernel+BSS [0x%llx..0x%llx)\n",
		        label,
		        (unsigned long long)dtb_pa, (unsigned long long)(dtb_pa + dtb_size),
		        (unsigned long long)kernel_load_pa, (unsigned long long)(kernel_load_pa + kernel_mem_sz));
		return -EINVAL;
	}
	if (has_initrd && initrd_pa < dtb_pa + dtb_size && initrd_pa + initrd_len > dtb_pa) {
		fprintf(stderr, "ERROR: %s [0x%llx..0x%llx) overlaps initrd [0x%llx..0x%llx)\n",
		        label,
		        (unsigned long long)dtb_pa, (unsigned long long)(dtb_pa + dtb_size),
		        (unsigned long long)initrd_pa, (unsigned long long)(initrd_pa + initrd_len));
		return -EINVAL;
	}
	return 0;
}

static uint64_t generate_attempt_id(void)
{
	uint64_t id = 0;
	int fd = open("/dev/urandom", O_RDONLY);
	if (fd >= 0) {
		ssize_t n = read(fd, &id, sizeof(id));
		close(fd);
		if (n == (ssize_t)sizeof(id) && id != 0ULL)
			return id;
	}
	{
		struct timespec ts_rt = {0, 0}, ts_mono = {0, 0};
		clock_gettime(CLOCK_REALTIME, &ts_rt);
		clock_gettime(CLOCK_MONOTONIC, &ts_mono);
		id = ((uint64_t)ts_rt.tv_sec << 32) ^ (uint64_t)ts_rt.tv_nsec ^
		     ((uint64_t)ts_mono.tv_nsec << 16) ^
		     ((uint64_t)getpid() * 0x9e3779b97f4a7c15ULL);
		if (id == 0ULL)
			id = 1ULL;
	}
	return id;
}

static int write_text_file_synced(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	size_t len = strlen(text);
	size_t off = 0;
	const char *slash;

	if (fd < 0)
		return -errno;
	while (off < len) {
		ssize_t w = write(fd, text + off, len - off);
		if (w < 0) {
			if (errno == EINTR) continue;
			int err = -errno;
			close(fd);
			return err;
		}
		off += (size_t)w;
	}
	if (fsync(fd) != 0) {
		int err = -errno;
		close(fd);
		return err;
	}
	if (close(fd) != 0)
		return -errno;

	/* Sync parent directory entry so a newly created metadata file survives warm reset. */
	slash = strrchr(path, '/');
	if (slash) {
		char dir_buf[512];
		size_t dlen = (slash == path) ? 1 : (size_t)(slash - path);
		if (dlen < sizeof(dir_buf)) {
			int dfd;
			memcpy(dir_buf, path, dlen);
			dir_buf[dlen] = '\0';
			dfd = open(dir_buf, O_RDONLY | O_DIRECTORY);
			if (dfd >= 0) {
				if (fsync(dfd) != 0 && errno != EINVAL && errno != EROFS && errno != EBADF) {
					int err = -errno;
					close(dfd);
					return err;
				}
				close(dfd);
			}
		}
	}
	return 0;
}

/*
 * WDT bite canary: prove that a KPSS WDT bite with the stock kernel wedged
 * (IRQs masked, one CPU, nobody petting) resets the board back into STOCK and
 * not into Qualcomm download/crashdump mode. Pre-allocates an owned 4 KiB trace
 * page via RD08_KEXEC_IOC_ALLOC_TRACE (never writes unowned stock RAM) and
 * records its PA + stamp to canary_file before arming. On success this never
 * returns. Exit codes: 4 = armed & timed out (no bite), 5 = failed before arming.
 */
static int run_wdt_canary(int sec, const char *canary_file)
{
	struct rd08_kexec_wdt_canary req;
	uint64_t trace_pa = 0;
	int fd, rc, err;

	if (sec < (int)RD08_WDT_CANARY_MIN_SEC || sec > (int)RD08_WDT_CANARY_MAX_SEC) {
		fprintf(stderr, "ERROR: --wdt-canary must be %u..%u seconds\n",
		        RD08_WDT_CANARY_MIN_SEC, RD08_WDT_CANARY_MAX_SEC);
		return 2;
	}
	fd = open("/dev/rd08_kexec", O_RDWR);
	if (fd < 0) {
		perror("open(/dev/rd08_kexec)");
		return 5;
	}
	if (ioctl(fd, RD08_KEXEC_IOC_RESET, 0) != 0) {
		perror("RD08_KEXEC_IOC_RESET");
		close(fd);
		return 5;
	}
	if (ioctl(fd, RD08_KEXEC_IOC_ALLOC_TRACE, &trace_pa) != 0 || trace_pa == 0) {
		perror("RD08_KEXEC_IOC_ALLOC_TRACE");
		close(fd);
		return 5;
	}

	memset(&req, 0, sizeof(req));
	req.magic = RD08_WDT_CANARY_MAGIC;
	req.bite_sec = (uint32_t)sec;
	req.stamp = (uint64_t)time(NULL);

	if (canary_file) {
		char meta[128];
		snprintf(meta, sizeof(meta), "trace_pa=0x%llx stamp=%llu\n",
		         (unsigned long long)trace_pa, (unsigned long long)req.stamp);
		if (write_text_file_synced(canary_file, meta) != 0) {
			perror("write(--canary-file)");
			close(fd);
			return 5;
		}
	}

	printf("WDT-CANARY: owned_trace_pa=0x%llx stamp=%llu bite=%ds: offlining CPU1-7; the module then masks IRQs and arms KPSS WDT.\n",
	       (unsigned long long)trace_pa, (unsigned long long)req.stamp, sec);
	printf("WDT-CANARY: EXPECTED: warm reset within ~%ds, then STOCK boots by itself. If the board does not\n"
	       "            come back, it is stuck in download/crashdump mode -> power-cycle it and do NOT boot-once.\n", sec);
	fflush(stdout);
	sync();

	if (ensure_single_cpu0() != 0) {
		reonline_secondary_cpus();
		close(fd);
		return 5;
	}
	rc = ioctl(fd, RD08_KEXEC_IOC_WDT_CANARY, &req);
	err = errno;
	reonline_secondary_cpus();
	close(fd);

	if (rc == 0) {
		fprintf(stderr, "WDT-CANARY ERROR: ioctl returned success without a reset\n");
		return 5;
	}
	if (err == ETIMEDOUT) {
		fprintf(stderr, "WDT-CANARY FAILED: no WDT bite within %us -- the HW WDT rollback net is NOT effective.\n"
		        "                   Do NOT run boot-once until this is understood.\n",
		        (unsigned)sec + RD08_WDT_CANARY_GRACE_SEC);
		return 4;
	}
	fprintf(stderr, "WDT-CANARY ERROR (pre-arm): ioctl failed: %s\n", strerror(err));
	return 5;
}

static int arm_watchdog_fd(int wdt_sec)
{
	int fd;
	int timeout = wdt_sec;

	if (wdt_sec <= 0)
		return -1;
	fd = open("/dev/watchdog0", O_RDWR);
	if (fd < 0)
		fd = open("/dev/watchdog", O_RDWR);
	if (fd < 0) {
		if (errno == EBUSY) {
			fprintf(stderr, "INFO: /dev/watchdog0 already owned by procd; hardware WDT will be kicked via MMIO before jump\n");
		} else {
			perror("WARN: cannot open /dev/watchdog0");
		}
		return -1;
	}
	if (ioctl(fd, WDIOC_SETTIMEOUT, &timeout) != 0)
		perror("WARN: WDIOC_SETTIMEOUT");
	if (ioctl(fd, WDIOC_KEEPALIVE, 0) != 0)
		perror("WARN: WDIOC_KEEPALIVE");
	/* Intentionally keep fd open until kexec jumps without returning */
	return fd;
}

static void usage(const char *argv0)
{
	fprintf(stderr,
		"Usage: %s --kernel <Image> --dtb <rd08.dtb> [options]\n"
		"  --initrd <path>          Optional initramfs cpio/cpio.zst\n"
		"  --cmdline <str>          Kernel bootargs\n"
		"  --entry <hex>            2MB-aligned base PA (default 0x%llx)\n"
		"  --dtb-addr <hex>         DTB PA (0 = auto after kernel BSS)\n"
		"  --initrd-addr <hex>      Initrd PA (0 = auto after DTB)\n"
		"  --wdt-sec <sec>          Watchdog timeout seconds (default 30, 0=off)\n"
		"  --skip-dev-shutdown      Skip kernel device_shutdown()\n"
		"  --skip-syscore           Skip kernel syscore_shutdown()\n"
		"  --iomem <path>           Override /proc/iomem (for testing)\n"
		"  --kallsyms <path>        Override /proc/kallsyms (for testing)\n"
		"  --dry-run                Validate memory layout, FDT & syms only\n"
		"  --check-reserved         Verify stage-2 DTB keeps all stock firmware/TZ no-map regions, then exit\n"
		"  --kmod-dry-run           Exercise /dev/rd08_kexec staging & idmap without jumping\n"
		"  --exec                   Load into /dev/rd08_kexec and boot\n"
		"  --wdt-canary <sec>       DIAGNOSTIC: wedge stock with IRQs masked and let the HW WDT bite\n"
		"                           (proves a bite returns to stock, not download mode; resets the board)\n"
		"  --canary-file <path>     Record owned trace_pa + stamp here before arming --wdt-canary\n"
		"  --trace-pa-file <path>   Record module-owned flight-recorder PA + attempt_id here before --exec\n"
		"  --allow-trace-file-fail  Proceed with --exec even if persisting --trace-pa-file fails\n"
		"  --check-trace-pa <hex>   Validate a candidate trace PA against RAM & stage-2 DTB reserved regions\n",
		argv0, (unsigned long long)RD08_DEFAULT_ENTRY_PA);
}

int main(int argc, char **argv)
{
	const char *kernel_path = NULL, *dtb_path = NULL, *initrd_path = NULL;
	const char *cmdline = "console=ttyMSM0,115200n8 earlycon loglevel=7 "
	                      "panic=5 oops=panic pstore.compress=none watchdog.open_timeout=120";
	const char *iomem_path = "/proc/iomem";
	const char *kallsyms_path = "/proc/kallsyms";
	const char *canary_file = NULL;
	const char *trace_pa_file = NULL;
	uint64_t entry_base_pa = RD08_DEFAULT_ENTRY_PA;
	uint64_t dtb_pa = 0, initrd_pa = 0, check_trace_pa = 0;
	int wdt_sec = 30;
	int do_dry_run = 0, do_kmod_dry_run = 0, do_exec = 0, do_check_reserved = 0;
	int skip_dev_shut = 0, skip_syscore = 0, allow_trace_file_fail = 0;
	int wdt_canary_sec = 0;
	int i;

	uint8_t *kern_buf = NULL, *dtb_buf = NULL, *initrd_buf = NULL, *patched_dtb = NULL;
	size_t kern_len = 0, dtb_len = 0, initrd_len = 0, patched_dtb_len = 0;
	struct arm64_image_header hdr;
	uint64_t kernel_load_pa, kernel_mem_sz, kernel_end_pa;
	struct mem_range ram[32], rsv[64];
	size_t n_ram = 0, n_rsv = 0;
	struct rd08_kexec_syms syms;
	uint64_t window_start, window_end;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--kernel") == 0 && i + 1 < argc) kernel_path = argv[++i];
		else if (strcmp(argv[i], "--dtb") == 0 && i + 1 < argc) dtb_path = argv[++i];
		else if (strcmp(argv[i], "--initrd") == 0 && i + 1 < argc) initrd_path = argv[++i];
		else if (strcmp(argv[i], "--cmdline") == 0 && i + 1 < argc) cmdline = argv[++i];
		else if (strcmp(argv[i], "--entry") == 0 && i + 1 < argc) entry_base_pa = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--dtb-addr") == 0 && i + 1 < argc) dtb_pa = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--initrd-addr") == 0 && i + 1 < argc) initrd_pa = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--wdt-sec") == 0 && i + 1 < argc) wdt_sec = atoi(argv[++i]);
		else if (strcmp(argv[i], "--iomem") == 0 && i + 1 < argc) iomem_path = argv[++i];
		else if (strcmp(argv[i], "--kallsyms") == 0 && i + 1 < argc) kallsyms_path = argv[++i];
		else if (strcmp(argv[i], "--skip-dev-shutdown") == 0) skip_dev_shut = 1;
		else if (strcmp(argv[i], "--skip-syscore") == 0) skip_syscore = 1;
		else if (strcmp(argv[i], "--dry-run") == 0) do_dry_run = 1;
		else if (strcmp(argv[i], "--check-reserved") == 0) do_check_reserved = 1;
		else if (strcmp(argv[i], "--kmod-dry-run") == 0) do_kmod_dry_run = 1;
		else if (strcmp(argv[i], "--exec") == 0) do_exec = 1;
		else if (strcmp(argv[i], "--wdt-canary") == 0 && i + 1 < argc) wdt_canary_sec = atoi(argv[++i]);
		else if (strcmp(argv[i], "--canary-file") == 0 && i + 1 < argc) canary_file = argv[++i];
		else if (strcmp(argv[i], "--trace-pa-file") == 0 && i + 1 < argc) trace_pa_file = argv[++i];
		else if (strcmp(argv[i], "--allow-trace-file-fail") == 0) allow_trace_file_fail = 1;
		else if (strcmp(argv[i], "--check-trace-pa") == 0 && i + 1 < argc) check_trace_pa = strtoull(argv[++i], NULL, 0);
		else {
			usage(argv[0]);
			return 2;
		}
	}

	if (wdt_canary_sec != 0) {
		if (do_dry_run || do_kmod_dry_run || do_exec || do_check_reserved) {
			fprintf(stderr, "ERROR: --wdt-canary cannot be combined with other modes\n");
			return 2;
		}
		return run_wdt_canary(wdt_canary_sec, canary_file);
	}

	if (!kernel_path || !dtb_path ||
	    (!do_dry_run && !do_kmod_dry_run && !do_exec && !do_check_reserved)) {
		usage(argv[0]);
		return 2;
	}

	if (read_entire_file(kernel_path, &kern_buf, &kern_len) != 0) {
		fprintf(stderr, "ERROR: failed to read kernel '%s'\n", kernel_path);
		return 1;
	}
	if (kern_len < sizeof(hdr)) {
		fprintf(stderr, "ERROR: kernel image too small (%zu bytes)\n", kern_len);
		return 1;
	}
	memcpy(&hdr, kern_buf, sizeof(hdr));
	if (hdr.magic != ARM64_IMAGE_MAGIC) {
		fprintf(stderr, "ERROR: invalid ARM64 Image magic 0x%08x (expected 0x%08x; decompress Image.gz first)\n",
		        hdr.magic, ARM64_IMAGE_MAGIC);
		return 1;
	}
	if ((entry_base_pa & ((2ULL << 20) - 1ULL)) != 0ULL) {
		fprintf(stderr, "ERROR: --entry 0x%llx must be 2 MiB aligned\n", (unsigned long long)entry_base_pa);
		return 1;
	}

	kernel_load_pa = entry_base_pa + hdr.text_offset;
	kernel_mem_sz = (hdr.image_size > kern_len) ? hdr.image_size : (uint64_t)kern_len;
	kernel_end_pa = ALIGN_UP(kernel_load_pa + kernel_mem_sz, 0x200000ULL);

	if (read_entire_file(dtb_path, &dtb_buf, &dtb_len) != 0) {
		fprintf(stderr, "ERROR: failed to read dtb '%s'\n", dtb_path);
		return 1;
	}
	if (initrd_path) {
		if (read_entire_file(initrd_path, &initrd_buf, &initrd_len) != 0) {
			fprintf(stderr, "ERROR: failed to read initrd '%s'\n", initrd_path);
			return 1;
		}
	}

	if (dtb_pa == 0)
		dtb_pa = kernel_end_pa;
	if ((dtb_pa & 7ULL) != 0ULL) {
		fprintf(stderr, "ERROR: dtb address 0x%llx must be 8-byte aligned\n", (unsigned long long)dtb_pa);
		return 1;
	}

	/* Measure patched DTB size cleanly before auto-placing initrd */
	if (initrd_buf && initrd_pa == 0) {
		uint8_t *tmp_dtb = NULL;
		size_t tmp_len = 0;
		if (fdt_patch_chosen(dtb_buf, dtb_len, cmdline,
		                     dtb_pa + 0x10000ULL, dtb_pa + 0x20000ULL,
		                     &tmp_dtb, &tmp_len) != 0) {
			fprintf(stderr, "ERROR: invalid or corrupt DTB '%s'\n", dtb_path);
			return 1;
		}
		/* +RD08_DTB_TRACE_SLACK: the trace /memreserve/ entry added after
		 * SET_BOOT grows the DTB; keep the auto-placed initrd clear of it. */
		initrd_pa = ALIGN_UP(dtb_pa + tmp_len + RD08_DTB_TRACE_SLACK, 0x10000ULL);
		free(tmp_dtb);
	}
	/* The module refuses a misaligned segment (8-byte copies run with the MMU off) */
	if (initrd_buf && (initrd_pa & 7ULL) != 0ULL) {
		fprintf(stderr, "ERROR: initrd address 0x%llx must be 8-byte aligned\n", (unsigned long long)initrd_pa);
		return 1;
	}

	if (fdt_patch_chosen(dtb_buf, dtb_len, cmdline,
	                     initrd_buf ? initrd_pa : 0ULL,
	                     initrd_buf ? (initrd_pa + initrd_len) : 0ULL,
	                     &patched_dtb, &patched_dtb_len) != 0) {
		fprintf(stderr, "ERROR: invalid or corrupt DTB '%s'\n", dtb_path);
		return 1;
	}

	if (parse_iomem(iomem_path, ram, &n_ram, rsv, &n_rsv, 64) != 0) {
		fprintf(stderr, "ERROR: failed to parse iomem '%s'\n", iomem_path);
		return 1;
	}

	if (validate_pa_range("kernel", kernel_load_pa, kernel_mem_sz, ram, n_ram, rsv, n_rsv) != 0)
		return 1;

	/*
	 * Validate DTB including the +RD08_DTB_TRACE_SLACK headroom reserved for
	 * adding the owned trace page's /memreserve/ after SET_BOOT (and re-run
	 * the same full check on the actual expanded DTB length below).
	 */
	if (validate_dtb_layout("dtb(+trace-slack)", dtb_pa,
	                        (uint64_t)patched_dtb_len + RD08_DTB_TRACE_SLACK,
	                        kernel_load_pa, kernel_mem_sz,
	                        initrd_buf != NULL, initrd_pa, (uint64_t)initrd_len,
	                        ram, n_ram, rsv, n_rsv) != 0)
		return 1;

	if (initrd_buf &&
	    validate_pa_range("initrd", initrd_pa, initrd_len, ram, n_ram, rsv, n_rsv) != 0)
		return 1;

	if (initrd_buf &&
	    initrd_pa < kernel_load_pa + kernel_mem_sz && initrd_pa + initrd_len > kernel_load_pa) {
		fprintf(stderr, "ERROR: initrd overlaps kernel+BSS\n");
		return 1;
	}

	/*
	 * Stage-2 reserved-memory safety: every stock firmware/TZ no-map region
	 * must still be reserved in the DTB we are about to boot. Enforced for a
	 * real --exec and for the standalone --check-reserved preflight. (Left out
	 * of --dry-run so the memory-layout unit tests keep using a minimal DTB.)
	 */
	if (do_check_reserved || do_exec) {
		int unprot = verify_stage2_reserved(patched_dtb, patched_dtb_len);
		if (unprot != 0) {
			fprintf(stderr,
			        "ERROR: refusing to boot: %d stock firmware/TZ region(s) unprotected in stage-2 DTB\n",
			        unprot);
			free(kern_buf); free(dtb_buf); free(initrd_buf); free(patched_dtb);
			return 1;
		}
		if (do_check_reserved && !do_exec && !do_kmod_dry_run) {
			if (check_trace_pa != 0ULL) {
				if (validate_pa_range("trace", check_trace_pa, RD08_TRACE_SIZE, ram, n_ram, rsv, n_rsv) != 0 ||
				    verify_trace_not_reserved(dtb_buf, dtb_len, check_trace_pa, RD08_TRACE_SIZE) != 0) {
					free(kern_buf); free(dtb_buf); free(initrd_buf); free(patched_dtb);
					return 1;
				}
			}
			printf("CHECK-RESERVED PASSED.\n");
			free(kern_buf); free(dtb_buf); free(initrd_buf); free(patched_dtb);
			return 0;
		}
	}

	if (check_trace_pa != 0ULL) {
		if (validate_pa_range("trace", check_trace_pa, RD08_TRACE_SIZE, ram, n_ram, rsv, n_rsv) != 0 ||
		    verify_trace_not_reserved(dtb_buf, dtb_len, check_trace_pa, RD08_TRACE_SIZE) != 0) {
			free(kern_buf); free(dtb_buf); free(initrd_buf); free(patched_dtb);
			return 1;
		}
	}

	memset(&syms, 0, sizeof(syms));
	syms.device_shutdown = lookup_kallsyms(kallsyms_path, "device_shutdown");
	syms.syscore_shutdown = lookup_kallsyms(kallsyms_path, "syscore_shutdown");
	syms.gic_cpu_if_down = lookup_kallsyms(kallsyms_path, "gic_cpu_if_down");
	syms.flush_dcache_area = lookup_kallsyms(kallsyms_path, "__flush_dcache_area");
	syms.smp_send_stop = lookup_kallsyms(kallsyms_path, "smp_send_stop");
	syms.__ioremap = lookup_kallsyms(kallsyms_path, "__ioremap");
	syms.iounmap = lookup_kallsyms(kallsyms_path, "iounmap");

	window_start = kernel_load_pa;
	/* Slack for the trace /memreserve/ entry (patched in after SET_BOOT,
	 * once the module has picked the owned page). */
	window_end = dtb_pa + patched_dtb_len + RD08_DTB_TRACE_SLACK;
	if (initrd_buf && initrd_pa + initrd_len > window_end)
		window_end = initrd_pa + initrd_len;
	if (kernel_load_pa + kernel_mem_sz > window_end)
		window_end = kernel_load_pa + kernel_mem_sz;

	printf("rd08-kexec-load plan:\n");
	printf("  kernel : file=%zu bytes text_off=0x%llx image_size=0x%llx -> PA 0x%llx\n",
	       kern_len, (unsigned long long)hdr.text_offset,
	       (unsigned long long)kernel_mem_sz, (unsigned long long)kernel_load_pa);
	printf("  dtb    : %zu bytes -> PA 0x%llx\n", patched_dtb_len, (unsigned long long)dtb_pa);
	if (initrd_buf)
		printf("  initrd : %zu bytes -> PA 0x%llx\n", initrd_len, (unsigned long long)initrd_pa);
	printf("  window : [0x%llx .. 0x%llx)\n", (unsigned long long)window_start, (unsigned long long)window_end);
	printf("  syms   : dev_shut=0x%llx syscore=0x%llx gic=0x%llx flush=0x%llx ioremap=0x%llx\n",
	       (unsigned long long)syms.device_shutdown, (unsigned long long)syms.syscore_shutdown,
	       (unsigned long long)syms.gic_cpu_if_down, (unsigned long long)syms.flush_dcache_area,
	       (unsigned long long)syms.__ioremap);

	if (do_dry_run && !do_exec && !do_kmod_dry_run) {
		printf("DRY-RUN PASSED.\n");
		free(kern_buf);
		free(dtb_buf);
		free(initrd_buf);
		free(patched_dtb);
		return 0;
	}

	if (do_exec) {
		printf("[loader] step 1: offlining secondary CPUs...\n");
		fflush(stdout);
		if (ensure_single_cpu0() != 0)
			return 1;
		printf("[loader] step 1 OK: CPU0 only\n");
		fflush(stdout);
	} else {
		if (pin_cpu0_only() != 0)
			return 1;
	}

	{
		int kfd = open("/dev/rd08_kexec", O_RDWR);
		int wfd = -1;
		struct rd08_kexec_boot boot;
		struct rd08_kexec_segment seg;
		struct rd08_kexec_status kst;

		if (kfd < 0) {
			perror("open(/dev/rd08_kexec)");
			return 1;
		}
		if (ioctl(kfd, RD08_KEXEC_IOC_RESET, 0) != 0) {
			perror("RD08_KEXEC_IOC_RESET");
			close(kfd);
			return 1;
		}
		if (ioctl(kfd, RD08_KEXEC_IOC_SET_SYMS, &syms) != 0) {
			perror("RD08_KEXEC_IOC_SET_SYMS");
			close(kfd);
			return 1;
		}

		uint64_t attempt_id = generate_attempt_id();

		memset(&boot, 0, sizeof(boot));
		boot.entry_pa = kernel_load_pa;
		boot.dtb_pa = dtb_pa;
		boot.range_start = window_start;
		boot.range_end = window_end;
		boot.wdt_timeout_sec = (uint32_t)wdt_sec;
		boot.attempt_id = attempt_id;
		if (skip_dev_shut) boot.flags |= RD08_BOOT_FLAG_SKIP_DEV_SHUTDOWN;
		if (skip_syscore)  boot.flags |= RD08_BOOT_FLAG_SKIP_SYSCORE;
		if (wdt_sec > 0 && do_exec) boot.flags |= RD08_BOOT_FLAG_PING_WDT;
		if (!do_exec && do_kmod_dry_run) boot.flags |= RD08_BOOT_FLAG_DRY_RUN;

		if (ioctl(kfd, RD08_KEXEC_IOC_SET_BOOT, &boot) != 0) {
			perror("RD08_KEXEC_IOC_SET_BOOT");
			close(kfd);
			if (do_exec) reonline_secondary_cpus();
			return 1;
		}

		/*
		 * Retrieve the module-owned 4 KiB flight-recorder PA allocated by
		 * SET_BOOT, add it to Stage-2's /memreserve/ so Linux 6.18 never
		 * overwrites it, re-run full address/overlap/reserved validation on
		 * the expanded DTB, and persist trace_pa + attempt_id before jumping.
		 */
		memset(&kst, 0, sizeof(kst));
		if (ioctl(kfd, RD08_KEXEC_IOC_STATUS, &kst) != 0 || kst.trace_pa == 0ULL) {
			/* SET_BOOT always allocates the owned page; without it there is
			 * nothing to /memreserve/ and no last_trace_pa to write. */
			fprintf(stderr, "ERROR: module reported no owned trace page after SET_BOOT; "
			        "refusing to continue without a reserved flight recorder\n");
			ioctl(kfd, RD08_KEXEC_IOC_RESET, 0);
			close(kfd);
			if (do_exec) reonline_secondary_cpus();
			return 1;
		}
		{
			uint8_t *dtb_with_trace = NULL;
			size_t dtb_with_trace_len = 0;

			/*
			 * Verify the module-owned trace PA lies in safe RAM, does not
			 * overlap any stock /proc/iomem reserved region or stage-2
			 * segment, AND does not overlap any existing Stage-2 DTB
			 * /reserved-memory or /memreserve/ region (e.g. q6_region/wcss)
			 * before adding our own /memreserve/ entry.
			 */
			if (validate_pa_range("trace", kst.trace_pa, RD08_TRACE_SIZE, ram, n_ram, rsv, n_rsv) != 0 ||
			    verify_trace_not_reserved(dtb_buf, dtb_len, kst.trace_pa, RD08_TRACE_SIZE) != 0 ||
			    (kst.trace_pa < kernel_load_pa + kernel_mem_sz && kst.trace_pa + RD08_TRACE_SIZE > kernel_load_pa) ||
			    (kst.trace_pa < dtb_pa + patched_dtb_len + RD08_DTB_TRACE_SLACK && kst.trace_pa + RD08_TRACE_SIZE > dtb_pa) ||
			    (initrd_buf && kst.trace_pa < initrd_pa + initrd_len && kst.trace_pa + RD08_TRACE_SIZE > initrd_pa)) {
				fprintf(stderr,
				        "ERROR: owned trace page 0x%llx conflicts with safe RAM, stage-2 DTB reserved regions, or staged segments\n",
				        (unsigned long long)kst.trace_pa);
				ioctl(kfd, RD08_KEXEC_IOC_RESET, 0);
				close(kfd);
				if (do_exec) reonline_secondary_cpus();
				return 1;
			}

			if (fdt_patch_chosen_ex(dtb_buf, dtb_len, cmdline,
			                        initrd_buf ? initrd_pa : 0ULL,
			                        initrd_buf ? (initrd_pa + initrd_len) : 0ULL,
			                        kst.trace_pa, RD08_TRACE_SIZE,
			                        &dtb_with_trace, &dtb_with_trace_len) != 0) {
				fprintf(stderr, "ERROR: could not add owned trace page 0x%llx to stage-2 DTB /memreserve/\n",
				        (unsigned long long)kst.trace_pa);
				ioctl(kfd, RD08_KEXEC_IOC_RESET, 0);
				close(kfd);
				if (do_exec) reonline_secondary_cpus();
				return 1;
			}
			if (validate_dtb_layout("dtb+trace", dtb_pa, (uint64_t)dtb_with_trace_len,
			                        kernel_load_pa, kernel_mem_sz,
			                        initrd_buf != NULL, initrd_pa, (uint64_t)initrd_len,
			                        ram, n_ram, rsv, n_rsv) != 0 ||
			    dtb_pa + dtb_with_trace_len > window_end ||
			    ((do_exec || do_check_reserved) &&
			     verify_stage2_reserved(dtb_with_trace, dtb_with_trace_len) != 0)) {
				fprintf(stderr,
				        "ERROR: expanded DTB with trace /memreserve/ (%zu bytes @ 0x%llx) failed post-expansion validation (window_end=0x%llx)\n",
				        dtb_with_trace_len, (unsigned long long)dtb_pa,
				        (unsigned long long)window_end);
				free(dtb_with_trace);
				ioctl(kfd, RD08_KEXEC_IOC_RESET, 0);
				close(kfd);
				if (do_exec) reonline_secondary_cpus();
				return 1;
			}

			free(patched_dtb);
			patched_dtb = dtb_with_trace;
			patched_dtb_len = dtb_with_trace_len;
			printf("  trace  : module-owned PA 0x%llx attempt_id=0x%016llx (4 KiB, added to /memreserve/)\n",
			       (unsigned long long)kst.trace_pa, (unsigned long long)attempt_id);

			if (trace_pa_file) {
				char buf[128];
				int wrc;
				snprintf(buf, sizeof(buf), "trace_pa=0x%llx attempt_id=0x%016llx\n",
				         (unsigned long long)kst.trace_pa,
				         (unsigned long long)attempt_id);
				wrc = write_text_file_synced(trace_pa_file, buf);
				if (wrc != 0) {
					if (allow_trace_file_fail) {
						fprintf(stderr,
						        "WARN: failed to persist --trace-pa-file '%s': %s (continuing due to --allow-trace-file-fail)\n",
						        trace_pa_file, strerror(-wrc));
					} else {
						fprintf(stderr,
						        "ERROR: failed to persist --trace-pa-file '%s': %s (refusing EXEC; pass --allow-trace-file-fail to override)\n",
						        trace_pa_file, strerror(-wrc));
						ioctl(kfd, RD08_KEXEC_IOC_RESET, 0);
						close(kfd);
						if (do_exec) reonline_secondary_cpus();
						return 1;
					}
				}
			}
		}

		memset(&seg, 0, sizeof(seg));
		seg.dst_pa = kernel_load_pa;
		seg.size = kern_len;
		seg.user_buf = (uint64_t)(uintptr_t)kern_buf;
		if (ioctl(kfd, RD08_KEXEC_IOC_ADD_SEGMENT, &seg) != 0) {
			perror("RD08_KEXEC_IOC_ADD_SEGMENT(kernel)");
			close(kfd);
			return 1;
		}

		memset(&seg, 0, sizeof(seg));
		seg.dst_pa = dtb_pa;
		seg.size = patched_dtb_len;
		seg.user_buf = (uint64_t)(uintptr_t)patched_dtb;
		if (ioctl(kfd, RD08_KEXEC_IOC_ADD_SEGMENT, &seg) != 0) {
			perror("RD08_KEXEC_IOC_ADD_SEGMENT(dtb)");
			close(kfd);
			return 1;
		}

		if (initrd_buf) {
			memset(&seg, 0, sizeof(seg));
			seg.dst_pa = initrd_pa;
			seg.size = initrd_len;
			seg.user_buf = (uint64_t)(uintptr_t)initrd_buf;
			if (ioctl(kfd, RD08_KEXEC_IOC_ADD_SEGMENT, &seg) != 0) {
				perror("RD08_KEXEC_IOC_ADD_SEGMENT(initrd)");
				close(kfd);
				return 1;
			}
		}

		if (do_exec) {
			printf("[loader] step 2 OK: segments staged into /dev/rd08_kexec\n");
			fflush(stdout);
		}

		if (do_exec && wdt_sec > 0) {
			wfd = arm_watchdog_fd(wdt_sec);
			printf("[loader] step 3 OK: wdt_sec=%d wfd=%d\n", wdt_sec, wfd);
			fflush(stdout);
		}

		if (do_exec) {
			printf("[loader] step 4: calling RD08_KEXEC_IOC_EXEC...\n");
		}
		fflush(stdout);
		fflush(stderr);
		sync();

		if (ioctl(kfd, RD08_KEXEC_IOC_EXEC, 0) != 0) {
			perror("RD08_KEXEC_IOC_EXEC");
			close(kfd);
			return 1;
		}
		if (!do_exec && do_kmod_dry_run) {
			memset(&kst, 0, sizeof(kst));
			if (ioctl(kfd, RD08_KEXEC_IOC_STATUS, &kst) == 0) {
				printf("KMOD-DRY-RUN PASSED (nr_segments=%u nr_pages=%u EL=%u).\n",
				       kst.nr_segments, kst.nr_pages, kst.current_el);
			} else {
				printf("KMOD-DRY-RUN PASSED.\n");
			}
			ioctl(kfd, RD08_KEXEC_IOC_RESET, 0);
		}
		if (wfd >= 0)
			close(wfd);
		close(kfd);
	}

	free(kern_buf);
	free(dtb_buf);
	free(initrd_buf);
	free(patched_dtb);
	return 0;
}
