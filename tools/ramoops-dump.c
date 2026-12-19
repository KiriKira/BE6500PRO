#include "../include/rd08_kexec_uapi.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define PERSISTENT_RAM_SIG 0x43474244U /* "DBGC" */

struct persistent_ram_buffer_hdr {
	uint32_t sig;
	uint32_t start;
	uint32_t size;
};

static const char *stage_name(uint32_t stage)
{
	switch (stage) {
	case RD08_STAGE_CANARY:        return "CANARY (warm-reboot persistence check)";
	case RD08_STAGE_EXEC_ENTER:    return "EXEC_ENTER (entered handle_exec)";
	case RD08_STAGE_DEV_SHUTDOWN:  return "DEV_SHUTDOWN (inside device_shutdown)";
	case RD08_STAGE_SYSCORE:       return "SYSCORE (inside syscore_shutdown)";
	case RD08_STAGE_GIC_DOWN:      return "GIC_DOWN (IRQ masked / gic_cpu_if_down)";
	case RD08_STAGE_BRANCH_TRAMP:  return "BRANCH_TRAMP (about to branch to tramp_pa)";
	case RD08_STAGE_TRAMP_CACHE_CLEAN: return "TRAMP_CACHE_CLEAN (MMU off, set/way clean of all caches)";
	case RD08_STAGE_TRAMP_MMU_OFF: return "TRAMP_MMU_OFF (MMU & caches disabled)";
	case RD08_STAGE_TRAMP_COPIED:  return "TRAMP_COPIED (segments copied & flushed)";
	case RD08_STAGE_TRAMP_JUMPING: return "TRAMP_JUMPING (branching to new Linux Image)";
	case RD08_STAGE_WDT_CANARY:    return "WDT_CANARY (bite test: stock wedged, IRQs masked, WDT armed)";
	default:                       return "UNKNOWN";
	}
}

static const char *stage_hint(const struct rd08_kexec_trace *tr)
{
	switch (tr->stage) {
	case RD08_STAGE_CANARY:
		return "Canary present: DRAM at 0x7e100000 preserved cleanly.";
	case RD08_STAGE_EXEC_ENTER:
		return "Hung right after entering handle_exec (check WDT ioremap).";
	case RD08_STAGE_DEV_SHUTDOWN:
		return "Hung inside stock device_shutdown(); retry with --skip-dev-shutdown (or --no-rmmod).";
	case RD08_STAGE_SYSCORE:
		return "Hung inside stock syscore_shutdown(); retry with --skip-syscore.";
	case RD08_STAGE_GIC_DOWN:
		return "Hung in gic_cpu_if_down() or dcache flush / idmap install.";
	case RD08_STAGE_BRANCH_TRAMP:
		return "Failed right on branching to tramp_pa or disabling SCTLR.M (check TTBR0 idmap / WXN).";
	case RD08_STAGE_TRAMP_CACHE_CLEAN:
		return "Hung in the trampoline's set/way cache clean (DC CISW trapped by EL2?). The WDT canary runs the same walk first.";
	case RD08_STAGE_TRAMP_MMU_OFF:
		return "Entered MMU-off trampoline, faulted mid-copy (check copy_table PAs / overlap).";
	case RD08_STAGE_TRAMP_COPIED:
		return "Copy loop finished, stopped before final trace flush.";
	case RD08_STAGE_WDT_CANARY:
		return "Canary stamp survived a warm reset that came after IRQs were masked, the set/way probe passed and the WDT was armed (stock 5.4 exposes no hardware reset-reason register).";
	case RD08_STAGE_TRAMP_JUMPING:
		if (tr->kernel_magic == 0x644d5241U && tr->dtb_magic == 0xedfe0dd0U)
			return "Trampoline verified Image ('ARMd') + DTB (0xd00dfeed) and entered Linux 6.18; check ramoops or preinit/diag logs.";
		return "Trampoline reached jump point but kernel_magic/dtb_magic mismatch! Check staged Image/DTB alignment.";
	default:
		return "Unrecognized flight recorder stage.";
	}
}

static int dump_ramoops_buffer(const uint8_t *buf, size_t total_size, FILE *out)
{
	size_t off = 0;
	int found = 0;

	/*
	 * Scan 4KB page boundaries (ramoops zones are page-aligned).
	 * Each persistent_ram_buffer has sig == 0x43474244, followed by start & size.
	 */
	while (off + sizeof(struct persistent_ram_buffer_hdr) <= total_size) {
		struct persistent_ram_buffer_hdr hdr;
		memcpy(&hdr, buf + off, sizeof(hdr));

		if (hdr.sig == PERSISTENT_RAM_SIG) {
			size_t max_payload = total_size - (off + sizeof(hdr));
			if (hdr.size > 0 && hdr.size <= max_payload && hdr.start <= hdr.size) {
				const uint8_t *payload = buf + off + sizeof(hdr);
				size_t tail_len = hdr.size - hdr.start;
				fprintf(out, "=== RAMOOPS ZONE @ +0x%zx (start=%u size=%u) ===\n",
				        off, hdr.start, hdr.size);
				if (tail_len > 0)
					fwrite(payload + hdr.start, 1, tail_len, out);
				if (hdr.start > 0)
					fwrite(payload, 1, hdr.start, out);
				fputc('\n', out);
				found++;
				off += sizeof(hdr) + hdr.size;
				off = (off + 4095U) & ~4095U;
				continue;
			}
		}
		off += 4096U;
	}
	return found;
}

static int print_trace_struct(const struct rd08_kexec_trace *tr, uint64_t addr)
{
	if (tr->magic != RD08_TRACE_MAGIC) {
		printf("No flight recorder signature at 0x%llx (saw magic=0x%08x, expected 0x%08x)\n",
		       (unsigned long long)addr, tr->magic, RD08_TRACE_MAGIC);
		return 3;
	}
	printf("=== RD08 KEXEC FLIGHT RECORDER @ 0x%llx ===\n", (unsigned long long)addr);
	printf("  magic        : 0x%08x (RD8T)\n", tr->magic);
	printf("  stage        : %u -> %s\n", tr->stage, stage_name(tr->stage));
	printf("  nr_pages     : %u (EL=%u)\n", tr->nr_pages, tr->current_el);
	printf("  entry_pa     : 0x%016llx\n", (unsigned long long)tr->entry_pa);
	printf("  dtb_pa       : 0x%016llx\n", (unsigned long long)tr->dtb_pa);
	printf("  tramp_pa     : 0x%016llx\n", (unsigned long long)tr->tramp_pa);
	printf("  pgd_pa       : 0x%016llx\n", (unsigned long long)tr->pgd_pa);
	printf("  sctlr_el1    : 0x%016llx\n", (unsigned long long)tr->sctlr_el1);
	printf("  tcr_el1      : 0x%016llx\n", (unsigned long long)tr->tcr_el1);
	printf("  bytes_copied : %llu (0x%llx)\n",
	       (unsigned long long)tr->bytes_copied, (unsigned long long)tr->bytes_copied);
	printf("  kernel_hdr0  : 0x%016llx\n", (unsigned long long)tr->kernel_hdr0);
	printf("  kernel_magic : 0x%08x\n", tr->kernel_magic);
	printf("  dtb_magic    : 0x%08x\n", tr->dtb_magic);
	printf("  canary_ts    : %llu\n", (unsigned long long)tr->canary_ts);
	if (tr->stage >= RD08_STAGE_EXEC_ENTER && tr->stage <= RD08_STAGE_TRAMP_JUMPING)
		printf("  session      : 0x%llx (owned trace PA of that EXEC attempt; compare last_trace_pa)\n",
		       (unsigned long long)tr->canary_ts);
	printf("  hint         : %s\n", stage_hint(tr));
	return 0;
}

static int write_canary(const char *mem_path, int is_file, uint64_t phys_addr, uint64_t ts)
{
	struct rd08_kexec_trace tr;
	int fd;

	memset(&tr, 0, sizeof(tr));
	tr.magic = RD08_TRACE_MAGIC;
	tr.stage = RD08_STAGE_CANARY;
	tr.canary_ts = ts;

	if (is_file) {
		fd = open(mem_path, O_RDWR | O_CREAT, 0644);
		if (fd < 0) {
			perror("open(--file)");
			return 1;
		}
		if (pwrite(fd, &tr, sizeof(tr), 0) != (ssize_t)sizeof(tr)) {
			perror("pwrite(--file)");
			close(fd);
			return 1;
		}
		fsync(fd);
		close(fd);
	} else {
		void *m;
		fd = open(mem_path, O_RDWR | O_SYNC);
		if (fd < 0) {
			perror("open(/dev/mem O_RDWR)");
			return 1;
		}
		m = mmap(NULL, RD08_TRACE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)phys_addr);
		if (m == MAP_FAILED) {
			perror("mmap(/dev/mem PROT_WRITE)");
			close(fd);
			return 1;
		}
		memcpy(m, &tr, sizeof(tr));
		msync(m, sizeof(tr), MS_SYNC);
		munmap(m, RD08_TRACE_SIZE);
		close(fd);
	}

	printf("Wrote kexec canary ts=%llu (RD8T) to %s @ 0x%llx\n",
	       (unsigned long long)ts, mem_path, (unsigned long long)phys_addr);
	return 0;
}

static int read_via_kexec_dev(const char *dev_path, uint64_t phys_addr, size_t size, uint8_t **out_buf)
{
	int fd;
	uint8_t *buf;
	struct rd08_kexec_read_diag req;

	if (size == 0) {
		errno = EINVAL;
		return -1;
	}

	fd = open(dev_path, O_RDWR);
	if (fd < 0)
		return -1;

	buf = calloc(1, size);
	if (!buf) {
		int saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}

	memset(&req, 0, sizeof(req));
	req.phys_addr = phys_addr;
	req.size = (uint64_t)size;
	req.user_buf = (uint64_t)(uintptr_t)buf;

	if (ioctl(fd, RD08_KEXEC_IOC_READ_DIAG, &req) < 0) {
		int saved = errno;
		free(buf);
		close(fd);
		errno = saved;
		return -1;
	}

	close(fd);
	*out_buf = buf;
	return 0;
}

int main(int argc, char **argv)
{
	uint64_t phys_addr = RD08_RAMOOPS_ADDR;
	size_t size = RD08_RAMOOPS_SIZE;
	int addr_set = 0, size_set = 0;
	const char *mem_path = "/dev/mem";
	const char *kexec_dev = "/dev/rd08_kexec";
	const char *raw_out = NULL;
	int is_file = 0, use_kexec_dev = 0, do_dump_trace = 0, do_write_canary = 0;
	uint64_t canary_ts = 0;
	int i, fd = -1, found = 0;
	const uint8_t *mem_buf = NULL;
	uint8_t *heap_buf = NULL;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--addr") == 0 && i + 1 < argc) {
			phys_addr = strtoull(argv[++i], NULL, 0);
			addr_set = 1;
		} else if (strcmp(argv[i], "--size") == 0 && i + 1 < argc) {
			size = (size_t)strtoull(argv[++i], NULL, 0);
			size_set = 1;
		} else if (strcmp(argv[i], "--mem") == 0 && i + 1 < argc) {
			mem_path = argv[++i];
		} else if (strcmp(argv[i], "--file") == 0 && i + 1 < argc) {
			mem_path = argv[++i];
			is_file = 1;
		} else if (strcmp(argv[i], "--kexec-dev") == 0 && i + 1 < argc) {
			kexec_dev = argv[++i];
			use_kexec_dev = 1;
		} else if (strcmp(argv[i], "--raw") == 0 && i + 1 < argc) {
			raw_out = argv[++i];
		} else if (strcmp(argv[i], "--dump-trace") == 0) {
			do_dump_trace = 1;
		} else if (strcmp(argv[i], "--write-canary") == 0 && i + 1 < argc) {
			do_write_canary = 1;
			canary_ts = strtoull(argv[++i], NULL, 0);
		} else {
			fprintf(stderr,
				"Usage: %s [--addr 0x%llx] [--size 0x%llx] [--mem /dev/mem | --file dump.bin | --kexec-dev /dev/rd08_kexec]\n"
				"          [--raw out.bin] [--dump-trace] [--write-canary <u64>]\n",
				argv[0], (unsigned long long)RD08_RAMOOPS_ADDR, (unsigned long long)RD08_RAMOOPS_SIZE);
			return 2;
		}
	}

	if (is_file && use_kexec_dev) {
		fprintf(stderr, "ERROR: --file and --kexec-dev are mutually exclusive\n");
		return 2;
	}

	if (do_write_canary) {
		if (!addr_set)
			phys_addr = RD08_TRACE_PHYS_ADDR;
		return write_canary(mem_path, is_file, phys_addr, canary_ts);
	}

	if (do_dump_trace) {
		if (!addr_set)
			phys_addr = RD08_TRACE_PHYS_ADDR;
		if (!size_set)
			size = RD08_TRACE_SIZE;
	}

	if (is_file) {
		fd = open(mem_path, O_RDONLY);
		if (fd < 0) {
			perror("open");
			return 1;
		}
		heap_buf = calloc(1, size);
		if (!heap_buf) {
			close(fd);
			return 1;
		}
		ssize_t n = read(fd, heap_buf, size);
		if (n <= 0) {
			perror("read");
			free(heap_buf);
			close(fd);
			return 1;
		}
		size = (size_t)n;
		mem_buf = heap_buf;
	} else if (use_kexec_dev) {
		if (read_via_kexec_dev(kexec_dev, phys_addr, size, &heap_buf) != 0) {
			fprintf(stderr,
				"ERROR: failed reading diag RAM via %s: %s (ensure rd08_kexec.ko is loaded)\n",
				kexec_dev, strerror(errno));
			return 1;
		}
		mem_buf = heap_buf;
	} else {
		fd = open(mem_path, O_RDONLY);
		if (fd < 0) {
			int open_err = errno;
			if ((open_err == EPERM || open_err == EACCES || open_err == ENOENT) &&
			    read_via_kexec_dev(kexec_dev, phys_addr, size, &heap_buf) == 0) {
				mem_buf = heap_buf;
			} else {
				fprintf(stderr,
					"ERROR: open(%s): %s (and fallback %s failed: %s; check CONFIG_STRICT_DEVMEM / load rd08_kexec.ko)\n",
					mem_path, strerror(open_err), kexec_dev, strerror(errno));
				return 1;
			}
		} else {
			void *m = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, (off_t)phys_addr);
			if (m != MAP_FAILED) {
				mem_buf = (const uint8_t *)m;
			} else {
				int mmap_err = errno;
				close(fd);
				fd = -1;
				if ((mmap_err == EPERM || mmap_err == EACCES || mmap_err == ENOENT) &&
				    read_via_kexec_dev(kexec_dev, phys_addr, size, &heap_buf) == 0) {
					mem_buf = heap_buf;
				} else {
					fprintf(stderr,
						"ERROR: mmap(%s): %s (fallback %s failed: %s; CONFIG_STRICT_DEVMEM may require loading rd08_kexec.ko)\n",
						mem_path, strerror(mmap_err), kexec_dev, strerror(errno));
					return 1;
				}
			}
		}
	}

	if (raw_out) {
		FILE *rf = fopen(raw_out, "wb");
		if (!rf) {
			perror("fopen(--raw)");
		} else {
			fwrite(mem_buf, 1, size, rf);
			fclose(rf);
		}
	}

	if (do_dump_trace) {
		struct rd08_kexec_trace tr;
		int rc;
		if (size < sizeof(tr)) {
			fprintf(stderr, "ERROR: trace buffer too small (%zu < %zu)\n", size, sizeof(tr));
			rc = 1;
		} else {
			memcpy(&tr, mem_buf, sizeof(tr));
			rc = print_trace_struct(&tr, phys_addr);
		}
		if (heap_buf)
			free(heap_buf);
		else if (mem_buf)
			munmap((void *)(uintptr_t)mem_buf, size);
		if (fd >= 0)
			close(fd);
		return rc;
	}

	found = dump_ramoops_buffer(mem_buf, size, stdout);
	if (found == 0)
		printf("No ramoops DBGC zones found at 0x%llx (%zu bytes)\n",
		       (unsigned long long)phys_addr, size);

	if (heap_buf)
		free(heap_buf);
	else if (mem_buf)
		munmap((void *)(uintptr_t)mem_buf, size);
	if (fd >= 0)
		close(fd);
	return (found > 0) ? 0 : 3;
}
