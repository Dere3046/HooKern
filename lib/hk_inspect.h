// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef LKMHOOK_HK_INSPECT_H
#define LKMHOOK_HK_INSPECT_H

#include <linux/types.h>

#include "hk.h"
#include "hk_insn.h"
#include "hk_inline.h"
#include "hk_kprobe.h"
#include "hk_patch.h"

#define HK_INSPECT_HOPS_MAX	8
#define HK_INSPECT_WORDS_MAX	HK_INLINE_ENTRY_MAX

#define HK_INSPECT_F_ROUTE		(1U << 0)
#define HK_INSPECT_F_ENTRY		(1U << 1)
#define HK_INSPECT_F_KPROBE		(1U << 2)
#define HK_INSPECT_F_INLINE		(1U << 3)
#define HK_INSPECT_F_ALL		(HK_INSPECT_F_ROUTE | HK_INSPECT_F_ENTRY | \
					 HK_INSPECT_F_KPROBE | HK_INSPECT_F_INLINE)
#define HK_INSPECT_F_NO_FOLLOW		(1U << 4)
#define HK_INSPECT_F_NO_COLLIDE		(1U << 5)

struct hk_inspect_info {
	u32 size;
	u32 ask_flags;
	const char *sym;
	unsigned long addr;
	unsigned long target;

	u32 hop_count;
	unsigned long hops[HK_INSPECT_HOPS_MAX];

	u32 entry_flags;
	u32 pad_count;
	u32 insns[HK_INSPECT_WORDS_MAX];
	u32 insn_count;

	bool route_ok;
	struct hk_route route;

	u32 kp_gates;
	int kp_state;
	const char *kp_reason;
	unsigned long kp_pad_addr;

	bool inline_ok;
	u32 inline_words;
	unsigned long collide_addr;
	int inline_state;
	const char *inline_reason;
};

#define HK_INSPECT_INIT { .size = sizeof(struct hk_inspect_info) }

int hk_inspect(const char *sym, unsigned long addr, u32 flags,
	       struct hk_inspect_info *out);

static inline int hk_inspect_sym(const char *sym, struct hk_inspect_info *out)
{
	return hk_inspect(sym, 0, 0, out);
}

static inline int hk_inspect_addr(unsigned long addr,
				  struct hk_inspect_info *out)
{
	return hk_inspect(NULL, addr, 0, out);
}

#endif
