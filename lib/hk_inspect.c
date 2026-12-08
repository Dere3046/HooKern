// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#include "hk.h"
#include "hk_inspect.h"

#ifdef HK_NO_INLINE
static void hk_inspect_entry_fallback(unsigned long addr,
				      struct hk_inspect_info *tmp)
{
	u32 i;

	if (!hk_insn_addr_ok(addr))
		return;
	tmp->target = addr;
	tmp->hops[0] = addr;
	tmp->hop_count = 1;
	for (i = 0; i < HK_INSPECT_WORDS_MAX; i++) {
		u32 insn = 0;

		if (copy_from_kernel_nofault(&insn,
					     (const void *)(addr + i * 4),
					     sizeof(insn))) {
			tmp->entry_flags |= HK_ENTRY_F_FAULT;
			break;
		}
		tmp->insns[i] = insn;
		tmp->insn_count++;
		tmp->entry_flags |= HK_ENTRY_F_READABLE;
		if (hk_insn_is_bti(insn))
			tmp->entry_flags |= HK_ENTRY_F_BTI;
		if (insn == 0xD503233F || insn == 0xD503237F)
			tmp->entry_flags |= HK_ENTRY_F_PAC;
	}
	for (i = 0; i < tmp->insn_count && hk_insn_is_pad(tmp->insns[i]); i++)
		tmp->pad_count++;
}
#endif

static void hk_inspect_inline_part(const char *sym, unsigned long addr,
				   u32 flags, u32 ask,
				   struct hk_inspect_info *tmp)
{
#ifndef HK_NO_INLINE
	struct hk_inline_plan plan;
	bool follow = !(flags & HK_INSPECT_F_NO_FOLLOW);
	bool collide = (ask & HK_INSPECT_F_INLINE) &&
		       !(flags & HK_INSPECT_F_NO_COLLIDE);
	u32 n;

	if (hk_inline_analyze(sym, addr, follow, collide, &plan))
		return;

	tmp->addr = plan.addr;
	tmp->target = plan.target;
	n = min_t(u32, plan.hop_count, ARRAY_SIZE(tmp->hops));
	memcpy(tmp->hops, plan.hops, n * sizeof(tmp->hops[0]));
	tmp->hop_count = n;

	tmp->entry_flags = plan.entry_flags;
	tmp->pad_count = plan.pad_count;
	n = min_t(u32, plan.insn_count, ARRAY_SIZE(tmp->insns));
	memcpy(tmp->insns, plan.insns, n * sizeof(tmp->insns[0]));
	tmp->insn_count = n;

	tmp->inline_words = plan.relo_words;
	tmp->collide_addr = plan.collide_addr;
	tmp->inline_state = plan.state;
	tmp->inline_reason = plan.reason;
	tmp->inline_ok = (plan.state == HK_INLINE_PLAIN ||
			  plan.state == HK_INLINE_BRANCHED) &&
			 !(plan.entry_flags & HK_ENTRY_F_SHORT);
#else
	hk_inspect_entry_fallback(addr, tmp);
	tmp->inline_state = HK_INLINE_UNSUPPORTED;
	tmp->inline_reason = "inline disabled";
#endif
}

int hk_inspect(const char *sym, unsigned long addr, u32 flags,
	       struct hk_inspect_info *out)
{
	struct hk_inspect_info tmp;
	u32 out_sz;
	u32 ask;
	unsigned long pad = 0;

	if (!out || (!sym && !addr))
		return -EINVAL;
	out_sz = out->size ? out->size : (u32)sizeof(*out);
	if (out_sz < sizeof(u32))
		return -EINVAL;

	ask = (flags & HK_INSPECT_F_ALL) ? (flags & HK_INSPECT_F_ALL) :
					   HK_INSPECT_F_ALL;
	memset(&tmp, 0, sizeof(tmp));
	tmp.size = min_t(u32, out_sz, sizeof(tmp));
	tmp.ask_flags = ask;
	tmp.sym = sym;

	if (!addr && sym)
		addr = hk_resolve(sym);
	tmp.addr = addr;

	if (!addr) {
		tmp.inline_state = HK_INLINE_UNRESOLVED;
		tmp.inline_reason = "symbol not resolved";
		tmp.kp_state = HK_KPROBE_UNRESOLVED;
		tmp.kp_reason = "symbol not resolved";
		memcpy(out, &tmp, tmp.size);
		return 0;
	}

	if (ask & (HK_INSPECT_F_ENTRY | HK_INSPECT_F_INLINE))
		hk_inspect_inline_part(sym, addr, flags, ask, &tmp);

	if ((ask & HK_INSPECT_F_ROUTE)) {
		unsigned long ra = tmp.target ? tmp.target : addr;

		if (hk_addr_valid(ra)) {
#ifndef HK_NO_PATCH
			if (!hk_route_probe(ra, &tmp.route))
				tmp.route_ok = true;
#endif
		}
	}

	if (ask & HK_INSPECT_F_KPROBE) {
		enum hk_kprobe_state kst = HK_KPROBE_UNSUPPORTED;
		unsigned long ka = tmp.target ? tmp.target : addr;

		hk_kprobe_probe_gates(ka, sym, &tmp.kp_gates, &kst,
				      &tmp.kp_reason);
		tmp.kp_state = kst;
		if (hk_insn_addr_ok(ka) &&
		    !hk_kprobe_adjust_pad(ka, NULL, &pad))
			tmp.kp_pad_addr = pad;
	}

	memcpy(out, &tmp, tmp.size);
	return 0;
}
