#ifndef MI54_MOD_ABI_H
#define MI54_MOD_ABI_H

/*
 * Exact freestanding kernel module ABI for Xiaomi BE6500 Pro (RD08)
 * Stock kernel: Linux 5.4.213 #0 SMP PREEMPT aarch64 (gcc 7.5.0)
 * Verified against /lib/modules/5.4.213/bootconfig.ko and fuse.ko:
 *   - CONFIG_MODVERSIONS=n, CONFIG_MODULE_SIG=n
 *   - vermagic=5.4.213 SMP preempt mod_unload aarch64
 *   - sizeof(struct module) == 0x300
 *   - offsetof(struct module, name) == 0x18
 *   - offsetof(struct module, init) == 0x150
 *   - offsetof(struct module, exit) == 0x2c0
 *   - offsetof(struct file_operations, unlocked_ioctl) == 0x50
 *   - offsetof(struct file_operations, open) == 0x70
 *   - offsetof(struct file_operations, release) == 0x80
 *   - sizeof(struct file_operations) == 0x108
 *   - offsetof(struct miscdevice, minor) == 0x00
 *   - offsetof(struct miscdevice, name) == 0x08
 *   - offsetof(struct miscdevice, fops) == 0x10
 *   - sizeof(struct miscdevice) == 0x50
 */

#define __KERNEL_FREESTANDING__
#include "../include/rd08_kexec_uapi.h"

#ifndef NULL
#define NULL ((void *)0)
#endif

typedef unsigned long size_t;
typedef long          ssize_t;
typedef unsigned long uintptr_t;
typedef uint32_t      gfp_t;

#define KERN_INFO    "\001" "6"
#define KERN_WARNING "\001" "4"
#define KERN_ERR     "\001" "3"

#define GFP_KERNEL   0xcc0U
#define PAGE_SIZE    4096UL
#define PAGE_SHIFT   12

#define MISC_DYNAMIC_MINOR 255

#define EINVAL 22
#define ENOMEM 12
#define EBUSY  16
#define EFAULT 14
#define ENODEV 19
#define EINVAL_RET (-EINVAL)

#define MI54_THIS_MODULE_SIZE   0x300U
#define MI54_MOD_NAME_OFF       0x18U
#define MI54_MOD_INIT_OFF       0x150U
#define MI54_MOD_EXIT_OFF       0x2c0U

struct mi54_module {
	uint8_t pad0[MI54_MOD_NAME_OFF];
	char name[56];
	uint8_t pad1[MI54_MOD_INIT_OFF - (MI54_MOD_NAME_OFF + 56U)];
	int (*init)(void);
	uint8_t pad2[MI54_MOD_EXIT_OFF - (MI54_MOD_INIT_OFF + 8U)];
	void (*exit)(void);
	uint8_t pad3[MI54_THIS_MODULE_SIZE - (MI54_MOD_EXIT_OFF + 8U)];
} __attribute__((aligned(64)));

_Static_assert(sizeof(struct mi54_module) == 0x300, "struct module size mismatch");
_Static_assert(__builtin_offsetof(struct mi54_module, name) == 0x18, "name offset mismatch");
_Static_assert(__builtin_offsetof(struct mi54_module, init) == 0x150, "init offset mismatch");
_Static_assert(__builtin_offsetof(struct mi54_module, exit) == 0x2c0, "exit offset mismatch");

/* Verified from /lib/modules/5.4.213/fuse.ko (.rela.rodata size 0x108, release at +0x80) */
struct mi54_file_operations {
	struct mi54_module *owner;                 /* 0x00 */
	void *llseek;                              /* 0x08 */
	void *read;                                /* 0x10 */
	void *write;                               /* 0x18 */
	void *read_iter;                           /* 0x20 */
	void *write_iter;                          /* 0x28 */
	void *iopoll;                              /* 0x30 */
	void *iterate;                             /* 0x38 */
	void *iterate_shared;                      /* 0x40 */
	void *poll;                                /* 0x48 */
	long (*unlocked_ioctl)(void *file, unsigned int cmd, unsigned long arg); /* 0x50 */
	void *compat_ioctl;                        /* 0x58 */
	void *mmap;                                /* 0x60 */
	unsigned long mmap_supported_flags;        /* 0x68 */
	int (*open)(void *inode, void *file);      /* 0x70 */
	void *flush;                               /* 0x78 */
	int (*release)(void *inode, void *file);   /* 0x80 */
	void *pad_rest[16];                        /* 0x88..0x107 */
};

_Static_assert(sizeof(struct mi54_file_operations) == 0x108, "file_operations size mismatch");
_Static_assert(__builtin_offsetof(struct mi54_file_operations, unlocked_ioctl) == 0x50, "unlocked_ioctl offset mismatch");
_Static_assert(__builtin_offsetof(struct mi54_file_operations, open) == 0x70, "open offset mismatch");
_Static_assert(__builtin_offsetof(struct mi54_file_operations, release) == 0x80, "release offset mismatch");

struct mi54_list_head {
	struct mi54_list_head *next;
	struct mi54_list_head *prev;
};

/* Verified from Linux v5.4.213 include/linux/miscdevice.h & fuse.ko */
struct mi54_miscdevice {
	int minor;                                 /* 0x00 */
	int pad_minor;                             /* 0x04 */
	const char *name;                          /* 0x08 */
	const struct mi54_file_operations *fops;   /* 0x10 */
	struct mi54_list_head list;                /* 0x18..0x27 */
	void *parent;                              /* 0x28 */
	void *this_device;                         /* 0x30 */
	void *groups;                              /* 0x38 */
	const char *nodename;                      /* 0x40 */
	uint16_t mode;                             /* 0x48 */
	uint16_t pad_mode[3];                      /* 0x4a..0x4f */
};

_Static_assert(sizeof(struct mi54_miscdevice) == 0x50, "miscdevice size mismatch");
_Static_assert(__builtin_offsetof(struct mi54_miscdevice, fops) == 0x10, "miscdevice.fops offset mismatch");

#define MI54_MODINFO(tag, val) \
	__attribute__((section(".modinfo"), used, aligned(1))) \
	static const char __modinfo_##tag[] = #tag "=" val

#define MI54_DEFINE_MODULE(modname_str, init_fn, exit_fn) \
	int init_module(void) __attribute__((alias(#init_fn))); \
	void cleanup_module(void) __attribute__((alias(#exit_fn))); \
	__attribute__((section(".gnu.linkonce.this_module"), used)) \
	struct mi54_module __this_module = { \
		.name = modname_str, \
		.init = init_module, \
		.exit = cleanup_module, \
	}; \
	MI54_MODINFO(vermagic, "5.4.213 SMP preempt mod_unload aarch64"); \
	MI54_MODINFO(license, "GPL"); \
	MI54_MODINFO(name, modname_str); \
	MI54_MODINFO(depends, "")

/* Kernel exported functions verified in /proc/kallsyms & stock .ko */
extern int printk(const char *fmt, ...);
extern void *__kmalloc(size_t size, gfp_t flags);
extern void kfree(const void *objp);
extern unsigned long __get_free_pages(gfp_t gfp_mask, unsigned int order);
extern void free_pages(unsigned long addr, unsigned int order);
extern unsigned long __arch_copy_from_user(void *to, const void *from, unsigned long n);
extern unsigned long __arch_copy_to_user(void *to, const void *from, unsigned long n);
extern int misc_register(struct mi54_miscdevice *misc);
extern void misc_deregister(struct mi54_miscdevice *misc);
extern unsigned long kallsyms_lookup_name(const char *name);
extern void *memset(void *s, int c, size_t n);
extern void *memcpy(void *dest, const void *src, size_t n);

static inline uint64_t arm64_read_sysreg_currentel(void)
{
	uint64_t val;
	__asm__ volatile("mrs %0, CurrentEL" : "=r"(val));
	return val;
}

static inline uint64_t arm64_read_sctlr_el1(void)
{
	uint64_t val;
	__asm__ volatile("mrs %0, sctlr_el1" : "=r"(val));
	return val;
}

static inline uint64_t arm64_read_tcr_el1(void)
{
	uint64_t val;
	__asm__ volatile("mrs %0, tcr_el1" : "=r"(val));
	return val;
}

static inline uint64_t arm64_read_mair_el1(void)
{
	uint64_t val;
	__asm__ volatile("mrs %0, mair_el1" : "=r"(val));
	return val;
}

static inline uint64_t arm64_read_ttbr0_el1(void)
{
	uint64_t val;
	__asm__ volatile("mrs %0, ttbr0_el1" : "=r"(val));
	return val;
}

static inline uint64_t arm64_read_ttbr1_el1(void)
{
	uint64_t val;
	__asm__ volatile("mrs %0, ttbr1_el1" : "=r"(val));
	return val;
}

static inline uint64_t arm64_read_mpidr_el1(void)
{
	uint64_t val;
	__asm__ volatile("mrs %0, mpidr_el1" : "=r"(val));
	return val;
}

/*
 * Hardware EL1 VA->PA translation using AT S1E1R + PAR_EL1.
 * Returns 0 on translation fault; otherwise returns physical address.
 */
static inline uint64_t arm64_va_to_pa_hw(const void *va)
{
	uint64_t par;
	uint64_t addr = (uint64_t)(uintptr_t)va;
	unsigned long flags;

	__asm__ volatile(
		"mrs %0, daif\n"
		"msr daifset, #0xf\n"
		"at s1e1r, %1\n"
		"isb\n"
		"mrs %2, par_el1\n"
		"msr daif, %0\n"
		: "=&r"(flags), "+r"(addr), "=r"(par)
		:
		: "memory");

	if (par & 1ULL)
		return 0ULL;
	return (par & 0x0000fffffffff000ULL) | (addr & 0xfffULL);
}

#endif /* MI54_MOD_ABI_H */
