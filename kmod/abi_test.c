#include "mi54_mod_abi.h"

/*
 * Phase-2 zero-risk ABI & EL1 hardware inspection smoke module.
 * Does not modify hardware state or perform kexec.
 */
static int abi_test_init(void)
{
	uint64_t cur_el = arm64_read_sysreg_currentel();
	uint64_t sctlr = arm64_read_sctlr_el1();
	uint64_t tcr = arm64_read_tcr_el1();
	uint64_t mair = arm64_read_mair_el1();
	uint64_t ttbr0 = arm64_read_ttbr0_el1();
	uint64_t ttbr1 = arm64_read_ttbr1_el1();
	uint64_t mpidr = arm64_read_mpidr_el1();
	uint64_t dev_shut = kallsyms_lookup_name("device_shutdown");
	uint64_t syscore = kallsyms_lookup_name("syscore_shutdown");
	uint64_t gic_down = kallsyms_lookup_name("gic_cpu_if_down");
	uint64_t flush_dc = kallsyms_lookup_name("__flush_dcache_area");
	uint64_t self_pa = arm64_va_to_pa_hw((const void *)&abi_test_init);
	uint64_t sp0 = arm64_read_sp_el0();
	uint64_t addr_limit = *(const volatile uint64_t *)(uintptr_t)(sp0 + 8ULL);
	uint64_t user_ttbr0 = *(const volatile uint64_t *)(uintptr_t)(sp0 + 16ULL);

	printk(KERN_INFO "rd08_abi_test: loaded OK! CurrentEL=%llu (EL=%llu) MPIDR=0x%llx\n",
	       (unsigned long long)cur_el,
	       (unsigned long long)((cur_el >> 2) & 3ULL),
	       (unsigned long long)mpidr);
	printk(KERN_INFO "rd08_abi_test: SCTLR=0x%llx TCR=0x%llx (T0SZ=%llu T1SZ=%llu EPD0=%llu TG0=%llu)\n",
	       (unsigned long long)sctlr,
	       (unsigned long long)tcr,
	       (unsigned long long)(tcr & 0x3fULL),
	       (unsigned long long)((tcr >> 16) & 0x3fULL),
	       (unsigned long long)((tcr >> 7) & 1ULL),
	       (unsigned long long)((tcr >> 14) & 3ULL));
	printk(KERN_INFO "rd08_abi_test: MAIR=0x%llx TTBR0=0x%llx TTBR1=0x%llx init_pa=0x%llx\n",
	       (unsigned long long)mair,
	       (unsigned long long)ttbr0,
	       (unsigned long long)ttbr1,
	       (unsigned long long)self_pa);
	printk(KERN_INFO "rd08_abi_test: SW_PAN sp_el0=0x%llx addr_limit=0x%llx user_ttbr0=0x%llx\n",
	       (unsigned long long)sp0,
	       (unsigned long long)addr_limit,
	       (unsigned long long)user_ttbr0);
	printk(KERN_INFO "rd08_abi_test: syms device_shutdown=0x%llx syscore=0x%llx gic=0x%llx flush=0x%llx\n",
	       (unsigned long long)dev_shut,
	       (unsigned long long)syscore,
	       (unsigned long long)gic_down,
	       (unsigned long long)flush_dc);
	return 0;
}

static void abi_test_exit(void)
{
	printk(KERN_INFO "rd08_abi_test: unloaded cleanly\n");
}

MI54_DEFINE_MODULE("abi_test", abi_test_init, abi_test_exit);
