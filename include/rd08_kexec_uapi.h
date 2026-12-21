#ifndef RD08_KEXEC_UAPI_H
#define RD08_KEXEC_UAPI_H

#ifdef __KERNEL_FREESTANDING__
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef signed long long int64_t;
#else
#include <stdint.h>
#endif

/* Verified RD08 (Xiaomi BE6500 Pro) physical memory layout from /proc/iomem */
#define RD08_RAM_BASE             0x40000000ULL
#define RD08_RAM_END              0x80000000ULL

/*
 * Reserved / TZ / TME / SMEM / U-Boot / WCNSS / QCN9224 range:
 *   0x49b00000 - 0x562fffff (MUST NEVER BE TOUCHED)
 * Continuous safe System RAM window:
 *   0x56300000 - 0x7f6fffff
 * We place pstore/ramoops at 0x41000000 - 0x410fffff (1 MiB, very low RAM
 * right above stock 5.4 kernel code/data at 0x40080000..0x40c95fff) because
 * stock 5.4 mi_docker + sing-box consume ~658 MiB top-down and overwrite
 * 0x57000000..0x7e000000 on rollback, whereas 0x41000000..0x410fffff (~880 MiB
 * from top) was empirically verified 0/1024 untouched even 15 min after boot.
 *   0x41000000 - 0x410fffff (1 MiB): pstore/ramoops console & panic ring buffer
 *   0x7e100000 - 0x7e100fff (4 KiB): legacy kexec Flight Recorder (kept read-only)
 * and stop kernel/dtb/initrd placement below 0x7e000000 to avoid upper firmware
 * reservations (0x7e4f4000+).
 */
#define RD08_SAFE_RAM_START       0x56300000ULL
#define RD08_SAFE_RAM_END         0x7e000000ULL

#define RD08_RAMOOPS_ADDR         0x41000000ULL
#define RD08_RAMOOPS_SIZE         0x00100000ULL

#define RD08_TRACE_PHYS_ADDR      0x7e100000ULL
#define RD08_TRACE_SIZE           0x00001000ULL
#define RD08_TRACE_MAGIC          0x54384452U /* "RD8T" LE */

#define RD08_STAGE_CANARY         0U
#define RD08_STAGE_EXEC_ENTER     1U
#define RD08_STAGE_DEV_SHUTDOWN   2U
#define RD08_STAGE_SYSCORE        3U
#define RD08_STAGE_GIC_DOWN       4U
#define RD08_STAGE_BRANCH_TRAMP   5U
#define RD08_STAGE_TRAMP_CACHE_CLEAN 6U /* MMU off, set/way clean of all caches running */
#define RD08_STAGE_TRAMP_MMU_OFF  7U
#define RD08_STAGE_TRAMP_COPIED   8U
#define RD08_STAGE_TRAMP_JUMPING  9U
#define RD08_STAGE_WDT_CANARY     15U  /* WDT bite canary armed; only a WDT reset ends it */

struct rd08_kexec_trace {
	uint32_t magic;        /* +0x00 */
	uint32_t stage;        /* +0x04 */
	uint32_t nr_pages;     /* +0x08 */
	uint32_t current_el;   /* +0x0c */
	uint64_t entry_pa;     /* +0x10 */
	uint64_t dtb_pa;       /* +0x18 */
	uint64_t tramp_pa;     /* +0x20 */
	uint64_t pgd_pa;       /* +0x28 */
	uint64_t sctlr_el1;    /* +0x30 */
	uint64_t tcr_el1;      /* +0x38 */
	uint64_t bytes_copied; /* +0x40 */
	uint64_t kernel_hdr0;  /* +0x48 */
	uint32_t kernel_magic; /* +0x50 */
	uint32_t dtb_magic;    /* +0x54 */
	uint64_t canary_ts;    /* +0x58 */
};

/* Default safe staging physical addresses inside 660 MiB window */
#define RD08_DEFAULT_ENTRY_PA     0x58000000ULL
#define RD08_DEFAULT_DTB_PA       0x5c000000ULL
#define RD08_DEFAULT_INITRD_PA    0x5c200000ULL

/* Qualcomm KPSS watchdog MMIO base (b017000.watchdog) */
#define RD08_WDT_PHYS_BASE        0x0b017000ULL
#define RD08_WDT_REG_RST          0x04U
#define RD08_WDT_REG_EN           0x08U
#define RD08_WDT_REG_STS          0x0cU
#define RD08_WDT_REG_BARK         0x10U
#define RD08_WDT_REG_BITE         0x14U

#define RD08_MAX_SEGMENTS         16U
#define RD08_MAX_COPY_ENTRIES     32768U

/* Boot flags */
#define RD08_BOOT_FLAG_SKIP_DEV_SHUTDOWN  (1U << 0)
#define RD08_BOOT_FLAG_SKIP_SYSCORE       (1U << 1)
#define RD08_BOOT_FLAG_PING_WDT           (1U << 2)
#define RD08_BOOT_FLAG_DRY_RUN            (1U << 3)

struct rd08_kexec_syms {
	uint64_t device_shutdown;
	uint64_t syscore_shutdown;
	uint64_t gic_cpu_if_down;
	uint64_t flush_dcache_area;
	uint64_t smp_send_stop;
	uint64_t __ioremap;
	uint64_t iounmap;
};

struct rd08_kexec_segment {
	uint64_t dst_pa;
	uint64_t size;
	uint64_t user_buf;
	uint32_t flags;
	uint32_t reserved;
};

struct rd08_kexec_boot {
	uint64_t entry_pa;
	uint64_t dtb_pa;
	uint64_t range_start;
	uint64_t range_end;
	uint32_t wdt_timeout_sec;
	uint32_t flags;
	uint64_t attempt_id; /* unique per-EXEC session id stored in trace.canary_ts */
};

struct rd08_kexec_status {
	uint32_t nr_segments;
	uint32_t nr_pages;
	uint32_t current_el;
	uint32_t wdt_armed;
	uint64_t tramp_pa;
	uint64_t idmap_pgd_pa;
	uint64_t trace_pa;
};

/*
 * WDT bite canary (diagnostic only, never part of a boot). Answers whether the
 * board warm-resets back into stock (and whether DC CISW traps) when stock is
 * wedged with IRQs masked and nobody pets the KPSS WDT.
 * Callers pre-allocate an owned 4 KiB trace page via RD08_KEXEC_IOC_ALLOC_TRACE
 * and persist its PA + stamp to disk before invoking this ioctl (the module
 * never writes unowned fixed-address stock RAM). Inside the ioctl, the module
 * masks IRQs, runs one set/way clean of all caches (the trampoline's walk; a
 * trap there fails before arming), arms the KPSS WDT (BARK = bite - 1 s,
 * BITE = bite_sec), and ONLY AFTER arming succeeds stamps the owned trace page
 * (stage RD08_STAGE_WDT_CANARY, canary_ts = stamp), flushes it to DRAM, and
 * spins. It returns only if NO bite arrived within bite_sec +
 * RD08_WDT_CANARY_GRACE_SEC: it then restores the WDT registers, clears the
 * owned page, and fails with -ETIMEDOUT.
 * Secondary CPUs must be offline (otherwise procd keeps petting from them).
 */
#define RD08_WDT_CANARY_MAGIC     0x57444343U /* "CCDW" LE */
#define RD08_WDT_CANARY_MIN_SEC   5U
#define RD08_WDT_CANARY_MAX_SEC   30U
#define RD08_WDT_CANARY_GRACE_SEC 10U

struct rd08_kexec_wdt_canary {
	uint32_t magic;     /* must be RD08_WDT_CANARY_MAGIC */
	uint32_t bite_sec;  /* RD08_WDT_CANARY_MIN_SEC .. RD08_WDT_CANARY_MAX_SEC */
	uint64_t stamp;     /* copied to trace canary_ts: proves the post-reset page is THIS run */
};

struct rd08_kexec_read_diag {
	uint64_t phys_addr;
	uint64_t size;
	uint64_t user_buf;
};

/* Standard Linux generic _IOC encoding */
#define RD08_IOC_NONE   0U
#define RD08_IOC_WRITE  1U
#define RD08_IOC_READ   2U
#define RD08_IOC(dir, type, nr, size) \
	(((uint32_t)(dir) << 30) | ((uint32_t)(size) << 16) | ((uint32_t)(type) << 8) | (uint32_t)(nr))

#define RD08_KEXEC_MAGIC 'R'
#define RD08_KEXEC_IOC_RESET       RD08_IOC(RD08_IOC_NONE,  RD08_KEXEC_MAGIC, 0x01, 0)
#define RD08_KEXEC_IOC_SET_SYMS    RD08_IOC(RD08_IOC_WRITE, RD08_KEXEC_MAGIC, 0x02, sizeof(struct rd08_kexec_syms))
#define RD08_KEXEC_IOC_ADD_SEGMENT RD08_IOC(RD08_IOC_WRITE, RD08_KEXEC_MAGIC, 0x03, sizeof(struct rd08_kexec_segment))
#define RD08_KEXEC_IOC_SET_BOOT    RD08_IOC(RD08_IOC_WRITE, RD08_KEXEC_MAGIC, 0x04, sizeof(struct rd08_kexec_boot))
#define RD08_KEXEC_IOC_STATUS      RD08_IOC(RD08_IOC_READ,  RD08_KEXEC_MAGIC, 0x05, sizeof(struct rd08_kexec_status))
#define RD08_KEXEC_IOC_EXEC        RD08_IOC(RD08_IOC_NONE,  RD08_KEXEC_MAGIC, 0x06, 0)
#define RD08_KEXEC_IOC_READ_DIAG   RD08_IOC(RD08_IOC_WRITE, RD08_KEXEC_MAGIC, 0x07, sizeof(struct rd08_kexec_read_diag))
#define RD08_KEXEC_IOC_WDT_CANARY  RD08_IOC(RD08_IOC_WRITE, RD08_KEXEC_MAGIC, 0x08, sizeof(struct rd08_kexec_wdt_canary))
#define RD08_KEXEC_IOC_ALLOC_TRACE RD08_IOC(RD08_IOC_READ,  RD08_KEXEC_MAGIC, 0x09, sizeof(uint64_t))

#endif /* RD08_KEXEC_UAPI_H */
