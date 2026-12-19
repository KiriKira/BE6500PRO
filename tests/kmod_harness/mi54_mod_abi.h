/*
 * Userspace stand-in for kmod/mi54_mod_abi.h, used only by
 * tests/kmod_harness/harness.c. It is included BEFORE kmod/rd08_kexec.c and
 * claims the same include guard, so the module's own #include of the real
 * header becomes a no-op. The module source is compiled unchanged for
 * aarch64 Linux userspace and run under qemu-aarch64: kernel imports become
 * libc-backed fakes, EL1 system-register reads return constants, and
 * physical addresses come from a fake page table the harness controls.
 * Code paths that touch real hardware (EXEC past its guards, WDT canary)
 * are never called by the harness.
 */
#ifndef MI54_MOD_ABI_H
#define MI54_MOD_ABI_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../include/rd08_kexec_uapi.h"

typedef uint32_t gfp_t;

#define KERN_EMERG   "\001" "0"
#define KERN_INFO    "\001" "6"
#define KERN_WARNING "\001" "4"
#define KERN_ERR     "\001" "3"

#define GFP_KERNEL   0xcc0U
#define PAGE_SIZE    4096UL
#define PAGE_SHIFT   12
#define MISC_DYNAMIC_MINOR 255

#define EIO    5
#define EINVAL 22
#define ENOMEM 12
#define EBUSY  16
#define EFAULT 14
#define ENODEV 19
#define ETIMEDOUT 110
#define EINVAL_RET (-EINVAL)

struct mi54_module { char name[56]; int (*init)(void); void (*exit)(void); };

struct mi54_file_operations {
	struct mi54_module *owner;
	void *llseek, *read, *write, *read_iter, *write_iter, *iopoll, *iterate, *iterate_shared, *poll;
	long (*unlocked_ioctl)(void *file, unsigned int cmd, unsigned long arg);
	void *compat_ioctl, *mmap;
	unsigned long mmap_supported_flags;
	int (*open)(void *inode, void *file);
	void *flush;
	int (*release)(void *inode, void *file);
	void *pad_rest[16];
};

struct mi54_list_head { struct mi54_list_head *next, *prev; };

struct mi54_miscdevice {
	int minor;
	int pad_minor;
	const char *name;
	const struct mi54_file_operations *fops;
	struct mi54_list_head list;
	void *parent, *this_device, *groups;
	const char *nodename;
	uint16_t mode;
	uint16_t pad_mode[3];
};

#define MI54_MODINFO(tag, val)
#define MI54_DEFINE_MODULE(modname_str, init_fn, exit_fn) \
	int (*const harness_mod_init)(void) = init_fn; \
	void (*const harness_mod_exit)(void) = exit_fn

/* Fakes implemented in harness.c */
int printk(const char *fmt, ...);
void *__kmalloc(size_t size, gfp_t flags);
void kfree(const void *objp);
unsigned long __get_free_pages(gfp_t gfp_mask, unsigned int order);
void free_pages(unsigned long addr, unsigned int order);
int misc_register(struct mi54_miscdevice *misc);
void misc_deregister(struct mi54_miscdevice *misc);
unsigned long kallsyms_lookup_name(const char *name);
extern volatile unsigned long __cpu_online_mask;
unsigned long harness_copy_from_user(void *to, const void *from, unsigned long n);
uint64_t harness_va_to_pa(const void *va);

static inline uint64_t arm64_read_sysreg_currentel(void) { return 1ULL << 2; }
static inline uint64_t arm64_read_sctlr_el1(void) { return 0x30d0199dULL; }
static inline uint64_t arm64_read_tcr_el1(void) { return 0x34b5d5193519ULL; }
/* Linux 5.4 MAIR: Attr0 nGnRnE, 1 nGnRE, 2 GRE, 3 Normal-NC, 4 Normal-WB (0xff), 5 Normal-WT */
static inline uint64_t arm64_read_mair_el1(void) { return 0x0000bbff440c0400ULL; }
static inline uint64_t arm64_read_ttbr0_el1(void) { return 0; }
static inline uint64_t arm64_read_ttbr1_el1(void) { return 0; }
static inline uint64_t arm64_read_mpidr_el1(void) { return 0x80000000ULL; }
static inline uint64_t arm64_read_sp_el0(void) { return 0; }

static inline unsigned long mi54_copy_from_user(void *to, const void *from, unsigned long n)
{
	return harness_copy_from_user(to, from, n);
}

static inline unsigned long mi54_copy_to_user(void *to, const void *from, unsigned long n)
{
	memcpy(to, from, n);
	return 0;
}

static inline uint64_t arm64_va_to_pa_hw(const void *va)
{
	return harness_va_to_pa(va);
}

#endif /* MI54_MOD_ABI_H */
