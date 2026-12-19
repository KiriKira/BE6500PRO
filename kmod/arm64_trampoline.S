/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ARM64 physical-handoff kexec trampoline for RD08 (Linux 5.4 -> Linux 6.18)
 *
 * Called with VA == PA via TTBR0_EL1 idmap, interrupts masked (DAIF=0xf):
 *   x0 = copy_table_pa (chained 4KB pages of struct rd08_copy_entry)
 *   x1 = trace_pa      (RD08_TRACE_PHYS_ADDR, or 0 to skip)
 *   x2 = entry_pa      (new kernel Image physical load/entry address)
 *   x3 = dtb_pa        (patched DTB physical address)
 *
 * struct rd08_copy_entry (24 bytes):
 *   +0x00: uint64_t src_pa
 *   +0x08: uint64_t dst_pa
 *   +0x10: uint64_t len
 *   If len == 0 && src_pa != 0: chain to next copy_table page at src_pa
 *   If len == 0 && src_pa == 0: copy finished
 *
 * Uses zero stack/RAM writes before MMU disable.
 */

	.section .text.trampoline, "ax"
	.align 12
	.global rd08_arm64_trampoline_start
	.global rd08_arm64_trampoline_end

rd08_arm64_trampoline_start:
	mov	x19, x0			/* copy_table_pa */
	mov	x20, x1			/* trace_pa */
	mov	x21, x2			/* entry_pa */
	mov	x22, x3			/* dtb_pa */
	mov	x25, xzr		/* total bytes copied */

	/* Decode D-cache minimum line size from CTR_EL0[19:16]: 4 << DminLine */
	mrs	x9, ctr_el0
	ubfx	x9, x9, #16, #4
	mov	x23, #4
	lsl	x23, x23, x9		/* x23 = dcache_linesize */
	sub	x24, x23, #1		/* x24 = dcache_linemask */

	/* Disable MMU (bit 0), D-cache (bit 2), and I-cache (bit 12) */
	mrs	x9, sctlr_el1
	mov	x10, #((1 << 0) | (1 << 2) | (1 << 12))
	bic	x9, x9, x10
	msr	sctlr_el1, x9
	dsb	sy
	isb

	/* Invalidate all EL1 TLBs now that MMU is off */
	tlbi	vmalle1
	dsb	sy
	isb

	/*
	 * Clean and invalidate ALL data/unified caches up to LoC (L1D + L2 on
	 * Cortex-A53) by Set/Way BEFORE copying anything. Only CPU0 is online
	 * (CPU1-3 powered down via PSCI CPU_OFF) and IRQs are masked, and all
	 * staged source pages / copy tables / trampoline were already cleaned to
	 * PoC before MMU disable. Emptying L1/L2 here guarantees ZERO stale
	 * Stage-1 dirty lines remain anywhere in cache -- covering not only the
	 * copied kernel bytes, but also the ~358 KiB uncopied Image .bss /
	 * init_pg_dir tail and all other RAM that Linux 6.18 touches before
	 * enabling caches. Uses scratch registers x0..x12 only (x19..x25 kept).
	 *
	 * Record stage 6 first: if EL2 traps DC CISW there is no vector to take
	 * it with the MMU off, and the board hangs until the WDT bites. Stage 6
	 * (instead of 5 from the module) tells that hang apart from earlier ones.
	 * The module flushed the record before branching here, so its line is
	 * clean (or absent) and this non-cacheable store cannot be overwritten
	 * by a later write-back; the set/way walk only invalidates it.
	 */
	cbz	x20, .Lsetway_begin
	mov	w9, #6			/* RD08_STAGE_TRAMP_CACHE_CLEAN */
	str	w9, [x20, #0x04]
	dsb	sy
.Lsetway_begin:
	mrs	x0, clidr_el1
	ubfx	x1, x0, #24, #3		/* LoC (bits [26:24]) */
	lsl	x1, x1, #1		/* x1 = LoC * 2 */
	cbz	x1, .Ldcache_all_done
	mov	x2, xzr			/* x2 = level << 1 (0, 2, 4, ...) */
.Lsw_level_loop:
	add	x3, x2, x2, lsr #1	/* x3 = level * 3 */
	lsr	x4, x0, x3
	and	x4, x4, #7		/* Ctype for this level */
	cmp	x4, #2
	b.lt	.Lsw_next_level		/* 0=none, 1=I-only; skip */
	msr	csselr_el1, x2		/* select Data/Unified cache at level */
	isb
	mrs	x4, ccsidr_el1
	and	x5, x4, #7
	add	x5, x5, #4		/* x5 = log2(line_bytes) */
	ubfx	x6, x4, #3, #10		/* x6 = max_way (Associativity - 1) */
	clz	w7, w6			/* x7 = way_shift (32 - ceil(log2(Assoc))) */
	ubfx	x8, x4, #13, #15	/* x8 = max_set (NumSets - 1) */
	mov	x9, x6
.Lsw_way_loop:
	mov	x10, x8
.Lsw_set_loop:
	lsl	x11, x9, x7		/* way << way_shift */
	orr	x11, x11, x2		/* | (level << 1) */
	lsl	x12, x10, x5		/* set << log2(line_bytes) */
	orr	x11, x11, x12
	dc	cisw, x11
	subs	x10, x10, #1
	b.ge	.Lsw_set_loop
	subs	x9, x9, #1
	b.ge	.Lsw_way_loop
.Lsw_next_level:
	add	x2, x2, #2
	cmp	x2, x1
	b.lt	.Lsw_level_loop
.Ldcache_all_done:
	mov	x2, xzr
	msr	csselr_el1, x2
	dsb	sy
	isb

	cbz	x20, .Ltable_loop
	mov	w9, #7			/* RD08_STAGE_TRAMP_MMU_OFF */
	str	w9, [x20, #0x04]
	dc	ivac, x20
	dsb	sy

.Ltable_loop:
	ldp	x9, x10, [x19, #0]	/* x9 = src_pa, x10 = dst_pa */
	ldr	x11, [x19, #16]		/* x11 = len */
	cbnz	x11, .Lcopy_entry

	/* len == 0: either chain pointer (src_pa != 0) or end of table */
	cbz	x9, .Lcopy_done
	mov	x19, x9
	b	.Ltable_loop

.Lcopy_entry:
	add	x25, x25, x11		/* track cumulative bytes copied */
	mov	x12, x10		/* save dst_pa start for post-copy inval */
	add	x13, x10, x11		/* dst_pa end */

	/*
	 * PRE-COPY invalidate of [dst_pa, dst_pa+len): drop any stale (possibly
	 * dirty) cache lines left by Stage-1 over this physical range BEFORE we
	 * write the new kernel. With caches disabled our stores go straight to
	 * DRAM; without this, a stale dirty line evicted (or cleaned by the
	 * post-copy maintenance) would overwrite the freshly copied bytes.
	 * `dc ivac` only; even if a hypervisor upgrades IVAC->CIVAC, the clean
	 * happens here (before the copy), so the copy still wins.
	 */
	bic	x16, x10, x24		/* x16 = dst start, aligned down to line */
.Linv_pre_line:
	dc	ivac, x16
	add	x16, x16, x23
	cmp	x16, x13
	b.lo	.Linv_pre_line
	dsb	sy

	/* 8-byte copy loop */
.Lcopy_qword:
	cmp	x11, #8
	b.lo	.Lcopy_byte_check
	ldr	x14, [x9], #8
	str	x14, [x10], #8
	sub	x11, x11, #8
	b	.Lcopy_qword

.Lcopy_byte_check:
	cbz	x11, .Lflush_dst
.Lcopy_byte:
	ldrb	w14, [x9], #1
	strb	w14, [x10], #1
	subs	x11, x11, #1
	b.ne	.Lcopy_byte

.Lflush_dst:
	/*
	 * POST-COPY invalidate of the same range so no line (e.g. speculatively
	 * fetched) shadows DRAM once the new kernel enables caches. INVALIDATE
	 * ONLY (dc ivac, never civac): we must never clean/write-back over the
	 * freshly copied kernel. After the pre-copy invalidate and a caches-off
	 * (non-cacheable) copy there are no dirty lines to lose here.
	 */
	bic	x12, x12, x24
.Lflush_line:
	dc	ivac, x12
	add	x12, x12, x23
	cmp	x12, x13
	b.lo	.Lflush_line

	add	x19, x19, #24
	b	.Ltable_loop

.Lcopy_done:
	dsb	sy
	ic	iallu
	dsb	sy
	isb

	cbz	x20, .Ldo_boot
	str	x25, [x20, #0x40]	/* bytes_copied */
	ldr	x14, [x21, #0]		/* kernel_hdr0 */
	str	x14, [x20, #0x48]
	ldr	w14, [x21, #0x38]	/* kernel_magic (ARMd = 0x644d5241) */
	str	w14, [x20, #0x50]
	ldr	w14, [x22, #0]		/* dtb_magic (0xedfe0dd0 LE) */
	str	w14, [x20, #0x54]
	mov	w9, #8			/* RD08_STAGE_TRAMP_COPIED */
	str	w9, [x20, #0x04]
	dsb	sy
	mov	w9, #9			/* RD08_STAGE_TRAMP_JUMPING */
	str	w9, [x20, #0x04]
	mov	x14, x20
	add	x15, x20, #0x60
.Lflush_trace:
	dc	ivac, x14
	add	x14, x14, x23
	cmp	x14, x15
	b.lo	.Lflush_trace
	dsb	sy

.Ldo_boot:
	/* Enter new ARM64 Linux kernel per booting.rst: x0 = dtb_pa, x1..x3 = 0 */
	mov	x0, x22
	mov	x1, xzr
	mov	x2, xzr
	mov	x3, xzr
	br	x21

rd08_arm64_trampoline_end:
