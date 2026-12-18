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
 * We carve out 0x7e000000 - 0x7e100000 (1 MiB) for pstore/ramoops,
 * and stop below 0x7e000000 to avoid upper firmware reservations (0x7e4f4000+).
 */
#define RD08_SAFE_RAM_START       0x56300000ULL
#define RD08_SAFE_RAM_END         0x7e000000ULL

#define RD08_RAMOOPS_ADDR         0x7e000000ULL
#define RD08_RAMOOPS_SIZE         0x00100000ULL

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
};

struct rd08_kexec_status {
	uint32_t nr_segments;
	uint32_t nr_pages;
	uint32_t current_el;
	uint32_t wdt_armed;
	uint64_t tramp_pa;
	uint64_t idmap_pgd_pa;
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

#endif /* RD08_KEXEC_UAPI_H */
