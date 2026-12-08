// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

.section .text
.global hk_flush_icache
.type hk_flush_icache, %function
hk_flush_icache:
	.inst 0xd503245f
	ic ivau, x0
	dsb ish
	isb
	ret
.size hk_flush_icache, . - hk_flush_icache

.global hk_flush_dcache
.type hk_flush_dcache, %function
hk_flush_dcache:
	.inst 0xd503245f
	cbz x1, 2f
	mrs x2, ctr_el0
	ubfx x2, x2, #16, #4
	mov x3, #4
	lsl x3, x3, x2
	sub x2, x3, #1
	add x1, x0, x1
	bic x0, x0, x2
1:
	dc cvau, x0
	add x0, x0, x3
	cmp x0, x1
	b.lo 1b
	dsb ish
2:
	ret
.size hk_flush_dcache, . - hk_flush_dcache

.global hk_flush_icache_range
.type hk_flush_icache_range, %function
hk_flush_icache_range:
	.inst 0xd503245f
	cmp x1, x0
	b.ls 2f
	mrs x2, ctr_el0
	ubfx x3, x2, #16, #4
	mov x4, #4
	lsl x3, x4, x3
	sub x5, x3, #1
	bic x6, x0, x5
1:
	dc cvau, x6
	add x6, x6, x3
	cmp x6, x1
	b.lo 1b
	dsb ish
	ic ialluis
	dsb ish
	isb
2:
	ret
.size hk_flush_icache_range, . - hk_flush_icache_range
