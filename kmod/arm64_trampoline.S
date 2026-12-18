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

	cbz	x20, .Ltable_loop
	mov	w9, #7			/* RD08_STAGE_TRAMP_MMU_OFF */
	str	w9, [x20, #0x04]
	dc	civac, x20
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
	mov	x12, x10		/* save dst_pa start for cache clean/inval */
	add	x13, x10, x11		/* dst_pa end */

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
	/* Ensure no stale L1/L2 lines remain for dst_pa once new kernel enables caches */
	bic	x12, x12, x24
.Lflush_line:
	dc	civac, x12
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
	dc	civac, x14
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
