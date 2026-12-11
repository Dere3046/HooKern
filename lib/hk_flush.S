// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

.macro hk_bti_c
	.inst 0xd503245f
.endm

.macro hk_dc_cvau_range addr, end, line, mask, tmp
	mrs \tmp, ctr_el0
	ubfx \tmp, \tmp, #16, #4
	mov \mask, #4
	lsl \line, \mask, \tmp
	sub \mask, \line, #1
	bic \addr, \addr, \mask
.Ldc_loop_\@:
	dc cvau, \addr
	add \addr, \addr, \line
	cmp \addr, \end
	b.lo .Ldc_loop_\@
	dsb ish
.endm

.section .text
.global hk_flush_icache
.type hk_flush_icache, %function
hk_flush_icache:
	hk_bti_c
	ic ivau, x0
	dsb ish
	isb
	ret
.size hk_flush_icache, . - hk_flush_icache

.global hk_flush_dcache
.type hk_flush_dcache, %function
hk_flush_dcache:
	hk_bti_c
	cbz x1, 2f
	add x1, x0, x1
	hk_dc_cvau_range x0, x1, x2, x3, x4
2:
	ret
.size hk_flush_dcache, . - hk_flush_dcache

.global hk_flush_icache_range
.type hk_flush_icache_range, %function
hk_flush_icache_range:
	hk_bti_c
	cmp x1, x0
	b.ls 2f
	hk_dc_cvau_range x0, x1, x2, x3, x4
	ic ialluis
	dsb ish
	isb
2:
	ret
.size hk_flush_icache_range, . - hk_flush_icache_range
