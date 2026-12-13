// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/types.h>

#include "hk.h"
#include "hk_hook.h"
#include "hk_insn.h"

#define HK_HOOK_DRAIN_MS	100

/* lifecycle control precedes the tracking lock */
static DEFINE_MUTEX(g_hook_ctl_lock);
static DEFINE_MUTEX(g_hook_lock);
static LIST_HEAD(g_hooks);
static atomic_t g_hook_inflight = ATOMIC_INIT(0);
static bool g_hook_exit_reg;

#if !defined(HK_NO_KPROBE) && !defined(HK_NO_KRETPROBE)
typedef bool (*hk_mod_get_fn)(struct module *mod);
typedef void (*hk_mod_put_fn)(struct module *mod);

static hk_mod_get_fn g_mod_get;
static hk_mod_put_fn g_mod_put;
#endif

static void hk_hook_exit(void);
static int hk_hook_free_locked(struct hk_hook *h);

static unsigned int hk_hook_exit_pending(void)
{
	return hk_hook_pending() + hk_hook_inflight();
}

static struct hk_exit_ops g_hook_exit_ops = {
	.exit = hk_hook_exit,
	.pending = hk_hook_exit_pending,
};

static void hk_hook_ensure_exit(void)
{
	if (g_hook_exit_reg)
		return;
	g_hook_exit_reg = true;
	hk_exit_register(&g_hook_exit_ops);
}

static void hk_hook_track(struct hk_hook *h)
{
	mutex_lock(&g_hook_lock);
	if (!h->tracked) {
		list_add_tail(&h->track_list, &g_hooks);
		h->tracked = true;
	}
	mutex_unlock(&g_hook_lock);
}

static void hk_hook_untrack(struct hk_hook *h)
{
	mutex_lock(&g_hook_lock);
	if (h->tracked) {
		list_del(&h->track_list);
		h->tracked = false;
	}
	mutex_unlock(&g_hook_lock);
}

#if !defined(HK_NO_INLINE) || !defined(HK_NO_KPROBE) || \
	!defined(HK_NO_KRETPROBE)
static __nocfi noinline void
hk_hook_call_orig(const struct hk_hook_cfg *cfg, unsigned long orig)
{
	cfg->on_orig(orig, cfg->orig_arg);
}

static void hk_hook_publish_orig(const struct hk_hook_cfg *cfg,
				 unsigned long orig)
{
	if (cfg->orig_out) {
		WRITE_ONCE(*cfg->orig_out, (void *)orig);
		/* publish the original before the hook can be enabled */
		smp_wmb();
	}
	if (cfg->on_orig) {
		hk_hook_call_orig(cfg, orig);
		/* finish the callback before the hook can be enabled */
		smp_wmb();
	}
}
#endif

static __nocfi noinline int
hk_hook_call_pick(const struct hk_hook_cfg *in,
		  const struct hk_inspect_info *info, enum hk_hook_mode *chosen)
{
	return in->pick(info, chosen, in->pick_arg);
}

#ifndef HK_NO_KPROBE
static __nocfi noinline int
hk_hook_call_adjust(const struct hk_hook_cfg *in, unsigned long addr,
		    unsigned long *landed)
{
	return in->adjust(addr, in->adjust_arg, landed);
}

#ifndef HK_NO_KRETPROBE
static int hk_hook_pin_resolve(void)
{
	if (!hk_resolve("unregister_kretprobe")) {
		return -ENODATA;
	}
	if (!g_mod_get) {
		g_mod_get = (hk_mod_get_fn)hk_resolve("try_module_get");
	}
	if (!g_mod_put) {
		g_mod_put = (hk_mod_put_fn)hk_resolve("module_put");
	}
	if (!g_mod_get || !g_mod_put) {
		return -ENODATA;
	}
	return 0;
}

static __nocfi noinline bool hk_hook_get_ref(void)
{
	if (!g_mod_get || !THIS_MODULE) {
		return false;
	}
	return g_mod_get(THIS_MODULE);
}

static __nocfi noinline void hk_hook_put_ref(void)
{
	if (!g_mod_put || !THIS_MODULE) {
		return;
	}
	g_mod_put(THIS_MODULE);
}

static int hk_hook_pin_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	(void)ri;
	(void)regs;
	hk_hook_put_ref();
	/* finish the module put before publishing zero inflight calls */
	smp_mb__before_atomic();
	atomic_dec(&g_hook_inflight);
	return 0;
}
#endif

static bool hk_hook_task_enter(struct hk_hook *h)
{
	unsigned long flags;
	int err;

	/* atomic alloc required inside kprobe breakpoint handler */
	xa_lock_irqsave(&h->tasks, flags);
	err = __xa_insert(&h->tasks, (unsigned long)current, h, GFP_ATOMIC);
	xa_unlock_irqrestore(&h->tasks, flags);
	return err == 0;
}

static int hk_hook_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct hk_hook *h = container_of(p, struct hk_hook, u.kp.kp.kp);
#ifndef HK_NO_KRETPROBE
	bool pinned = false;
#endif

	if (!READ_ONCE(h->live_gate)) {
		return 0;
	}

	if (h->pre) {
		return h->pre(p, regs);
	}

#ifndef HK_NO_KRETPROBE
	/* pin before marking task guard so unpinned tasks never bypass permanently */
	if (h->flags & HK_HOOK_F_PIN_MOD) {
		if (!hk_hook_get_ref()) {
			return 0;
		}
		pinned = true;
	}
#endif

	if (h->flags & HK_HOOK_F_CALLER_GUARD) {
		if (within_module(hk_pac_strip(regs->regs[HK_REG_LR]),
				  THIS_MODULE)) {
			goto out;
		}
	} else if (!(h->flags & HK_HOOK_F_NO_GUARD)) {
		if (!hk_hook_task_enter(h)) {
			goto out;
		}
	}

#ifndef HK_NO_KRETPROBE
	if (pinned) {
		atomic_inc(&g_hook_inflight);
	}
#endif
	hk_regs_redirect(regs, READ_ONCE(h->repl));
	return 1;

out:
#ifndef HK_NO_KRETPROBE
	if (pinned) {
		hk_hook_put_ref();
	}
#endif
	return 0;
}

#ifndef HK_NO_KRETPROBE
static int hk_hook_drain(void)
{
	unsigned int i;

	for (i = 0; i < HK_HOOK_DRAIN_MS; i++) {
		if (!atomic_read(&g_hook_inflight)) {
			return 0;
		}
		msleep(1);
	}
	return -EBUSY;
}
#endif
#endif

bool hk_hook_enter(struct hk_hook *h)
{
	if (!h || h->mode != HK_HOOK_KPROBE || !h->repl || h->pre) {
		return false;
	}
	if (!READ_ONCE(h->live_gate)) {
		return false;
	}
	if (h->flags & (HK_HOOK_F_CALLER_GUARD | HK_HOOK_F_NO_GUARD)) {
		return false;
	}
#ifndef HK_NO_KPROBE
	return hk_hook_task_enter(h);
#else
	return false;
#endif
}

void hk_hook_leave(struct hk_hook *h)
{
	unsigned long flags;

	if (!h || h->mode != HK_HOOK_KPROBE || !h->repl || h->pre) {
		return;
	}
	if (h->flags & (HK_HOOK_F_CALLER_GUARD | HK_HOOK_F_NO_GUARD)) {
		return;
	}
	xa_lock_irqsave(&h->tasks, flags);
	__xa_erase(&h->tasks, (unsigned long)current);
	xa_unlock_irqrestore(&h->tasks, flags);
}

static int hk_hook_resolve_repl(const struct hk_hook_cfg *in,
				unsigned long *repl_out)
{
	unsigned long repl = 0;

	if (in->repl) {
		repl = (unsigned long)in->repl;
	} else if (in->repl_name) {
		repl = hk_resolve(in->repl_name);
		if (!repl)
			return -ENODATA;
	}
	if (repl && !hk_insn_addr_ok(repl))
		return -EINVAL;
	*repl_out = repl;
	return 0;
}

static bool hk_hook_mode_eligible(const struct hk_hook_cfg *in,
				  const struct hk_inspect_info *info,
				  enum hk_hook_mode mode)
{
	switch (mode) {
	case HK_HOOK_INLINE:
#ifdef HK_NO_INLINE
		return false;
#else
		if (!(in->repl || in->repl_name || in->stub ||
		      in->stub_name || in->decide)) {
			return false;
		}
		if (in->mode != HK_HOOK_AUTO &&
		    (in->pre || in->ret || in->entry)) {
			return false;
		}
		if (!(in->flags &
		      (HK_HOOK_F_NOSAFE_ENTRY | HK_HOOK_F_NOSAFE_WRITE)) &&
		    info->route_ok && info->route.block_map &&
		    in->write && in->write->slot == HK_SLOT_OWN) {
			return false;
		}
		if (in->flags & HK_HOOK_F_NOSAFE_ENTRY) {
			return !(info->entry_flags & HK_ENTRY_F_FAULT) &&
			       info->inline_state != HK_INLINE_UNRESOLVED;
		}
		return info->inline_state == HK_INLINE_PLAIN ||
		       info->inline_state == HK_INLINE_BRANCHED;
#endif
	case HK_HOOK_KPROBE:
#ifdef HK_NO_KPROBE
		return false;
#else
		if (!(in->repl || in->repl_name || in->pre)) {
			return false;
		}
		if (in->mode != HK_HOOK_AUTO &&
		    (in->ret || in->entry || in->decide ||
		     in->stub || in->stub_name)) {
			return false;
		}
		if (in->flags & HK_HOOK_F_NOSAFE_PROBE) {
			return !(info->kp_gates &
				 (HK_KP_F_NOT_KERNEL | HK_KP_F_UNALIGNED));
		}
		return info->kp_state == HK_KPROBE_OK;
#endif
	case HK_HOOK_KRETPROBE:
#ifdef HK_NO_KRETPROBE
		return false;
#else
		if (!in->ret) {
			return false;
		}
		if (in->flags & HK_HOOK_F_NOSAFE_PROBE) {
			return !(info->kp_gates &
				 (HK_KP_F_NOT_KERNEL | HK_KP_F_UNALIGNED));
		}
		return info->kp_state == HK_KPROBE_OK;
#endif
	default:
		return false;
	}
}

static int hk_hook_build_candidates(const struct hk_hook_cfg *in,
				    enum hk_hook_mode *cands,
				    unsigned int *count_out)
{
	struct hk_inspect_info info;
	enum hk_hook_mode order[4];
	enum hk_hook_mode chosen = HK_HOOK_NONE;
	unsigned int n = 0;
	unsigned int i;
	int ret;

	if (in->mode != HK_HOOK_AUTO) {
		cands[0] = in->mode;
		*count_out = 1;
		return 0;
	}

	memset(&info, 0, sizeof(info));
	info.size = sizeof(info);
	ret = hk_inspect(in->name, in->addr,
			 (in->flags & HK_HOOK_F_NO_FOLLOW) ?
			 HK_INSPECT_F_NO_FOLLOW : 0, &info);
	if (ret)
		return ret;
	if (!info.addr)
		return -ENODATA;

	if (in->pick) {
		ret = hk_hook_call_pick(in, &info, &chosen);
		if (ret) {
			return ret;
		}
		if (chosen <= HK_HOOK_NONE || chosen >= HK_HOOK_AUTO) {
			return -EINVAL;
		}
		cands[n++] = chosen;
		if (in->flags & HK_HOOK_F_NO_FALLBACK) {
			*count_out = n;
			return 0;
		}
	}

	if (in->order[0] != HK_HOOK_NONE) {
		memcpy(order, in->order, sizeof(order));
	} else {
		order[0] = HK_HOOK_INLINE;
		order[1] = HK_HOOK_KPROBE;
		order[2] = HK_HOOK_NONE;
		order[3] = HK_HOOK_NONE;
	}

	for (i = 0; i < ARRAY_SIZE(order); i++) {
		unsigned int j;
		bool dup = false;

		if (order[i] == HK_HOOK_NONE || order[i] == HK_HOOK_AUTO) {
			continue;
		}
		for (j = 0; j < n; j++) {
			if (cands[j] == order[i]) {
				dup = true;
			}
		}
		if (dup) {
			continue;
		}
		if (!in->pick && hk_hook_mode_eligible(in, &info, order[i])) {
			cands[n++] = order[i];
		} else if (in->pick && (in->flags & HK_HOOK_F_FALLBACK)) {
			cands[n++] = order[i];
		}
		if (in->flags & HK_HOOK_F_NO_FALLBACK) {
			break;
		}
	}

	if (!n)
		return -EOPNOTSUPP;
	*count_out = n;
	return 0;
}

static int hk_hook_prepare_inline(struct hk_hook *h,
				  const struct hk_hook_cfg *in,
				  unsigned long addr)
{
#ifdef HK_NO_INLINE
	(void)h;
	(void)in;
	(void)addr;
	return -EOPNOTSUPP;
#else
	struct hk_inline_cfg icfg;
	int ret;

	if (in->mode != HK_HOOK_AUTO && (in->pre || in->ret || in->entry))
		return -EINVAL;
	if (!(in->repl || in->repl_name || in->stub ||
	      in->stub_name || in->decide))
		return -EINVAL;

	memset(&icfg, 0, sizeof(icfg));
	icfg.size = sizeof(icfg);
	if (in->flags & HK_HOOK_F_ALLOW_PAC)
		icfg.flags |= HK_INLINE_F_ALLOW_PAC;
	if (in->flags & HK_HOOK_F_NO_FOLLOW)
		icfg.flags |= HK_INLINE_F_NO_FOLLOW;
	if (in->flags & HK_HOOK_F_HAS_KCFI)
		icfg.flags |= HK_INLINE_F_HAS_KCFI;
	if (in->flags & HK_HOOK_F_AUTO_KCFI) {
		icfg.flags |= HK_INLINE_F_AUTO_KCFI;
	}
	if (in->flags & HK_HOOK_F_NOSAFE_ENTRY) {
		icfg.flags |= HK_INLINE_F_NOSAFE_ENTRY;
	}
	if (in->flags & HK_HOOK_F_NOSAFE_WRITE) {
		icfg.flags |= HK_INLINE_F_NOSAFE_WRITE;
	}

	icfg.sym = in->name;
	icfg.addr = addr;
	icfg.wrapper_addr = (unsigned long)in->repl;
	icfg.stub_sym = in->stub_name;
	icfg.stub_addr = (unsigned long)in->stub;
	icfg.decide = in->decide;
	icfg.arg = in->arg;
	icfg.ret_mode = in->ret_mode;
	icfg.write = in->write;
	icfg.kcfi_id = in->kcfi_id;

	ret = hk_inline_prepare(&h->u.in, &icfg);
	if (ret)
		return ret;

	h->mode = HK_HOOK_INLINE;
	h->addr = h->u.in.addr;
	h->landed = h->u.in.addr;
	h->orig = h->u.in.orig;
	hk_hook_publish_orig(in, h->orig);
	WRITE_ONCE(h->state, HK_HOOK_PREPARED);
	return 0;
#endif
}

static int hk_hook_prepare_kprobe(struct hk_hook *h,
				  const struct hk_hook_cfg *in,
				  unsigned long addr, unsigned long repl)
{
#ifdef HK_NO_KPROBE
	(void)h;
	(void)in;
	(void)addr;
	(void)repl;
	return -EOPNOTSUPP;
#else
	unsigned long landed = addr;
	u32 gcount;

	if (in->mode != HK_HOOK_AUTO &&
	    (in->ret || in->entry || in->decide || in->stub || in->stub_name))
		return -EINVAL;
	if (!in->pre && !repl)
		return -EINVAL;
	gcount = !!(in->flags & HK_HOOK_F_TASK_GUARD) +
		 !!(in->flags & HK_HOOK_F_CALLER_GUARD) +
		 !!(in->flags & HK_HOOK_F_NO_GUARD);
	if (gcount > 1)
		return -EINVAL;
	if (in->flags & HK_HOOK_F_PIN_MOD) {
		if (!repl || in->pre) {
			return -EINVAL;
		}
#ifdef HK_NO_KRETPROBE
		return -EOPNOTSUPP;
#endif
	}

	if (in->adjust) {
		int ret = hk_hook_call_adjust(in, addr, &landed);

		if (ret) {
			return ret;
		}
		if (!hk_insn_addr_ok(landed)) {
			return -EINVAL;
		}
	}

	xa_init_flags(&h->tasks, XA_FLAGS_LOCK_IRQ);
	h->mode = HK_HOOK_KPROBE;
	h->addr = addr;
	h->landed = landed;
	h->orig = addr;
	h->repl = repl;
	h->pre = in->pre;
	h->adjust = in->adjust;
	h->adjust_arg = in->adjust_arg;
	h->live_gate = false;
	hk_hook_publish_orig(in, h->orig);
	WRITE_ONCE(h->state, HK_HOOK_PREPARED);
	return 0;
#endif
}

static int hk_hook_prepare_kretprobe(struct hk_hook *h,
				     const struct hk_hook_cfg *in,
				     unsigned long addr)
{
#ifdef HK_NO_KRETPROBE
	(void)h;
	(void)in;
	(void)addr;
	return -EOPNOTSUPP;
#else
	if (!in->ret)
		return -EINVAL;
	h->mode = HK_HOOK_KRETPROBE;
	h->addr = addr;
	h->landed = addr;
	h->orig = addr;
	h->kp_entry = in->entry;
	h->kp_ret = in->ret;
	h->kp_data_size = in->data_size;
	h->kp_maxactive = in->maxactive;
	hk_hook_publish_orig(in, h->orig);
	WRITE_ONCE(h->state, HK_HOOK_PREPARED);
	return 0;
#endif
}

static int hk_hook_prepare_mode(struct hk_hook *h, const struct hk_hook_cfg *in,
				enum hk_hook_mode mode, unsigned long addr,
				unsigned long repl)
{
	if (mode == HK_HOOK_INLINE)
		return hk_hook_prepare_inline(h, in, addr);
	if (mode == HK_HOOK_KPROBE)
		return hk_hook_prepare_kprobe(h, in, addr, repl);
	if (mode == HK_HOOK_KRETPROBE)
		return hk_hook_prepare_kretprobe(h, in, addr);
	return -EINVAL;
}

static int hk_hook_resolve_cfg(const struct hk_hook_cfg *cfg,
			       struct hk_hook_cfg *in,
			       enum hk_hook_mode *cands,
			       unsigned int *n_out,
			       unsigned long *addr_out,
			       unsigned long *repl_out,
			       int *stub_ret_out,
			       int *pin_ret_out)
{
	unsigned long addr;
	unsigned long repl;
#ifndef HK_NO_INLINE
	unsigned long stub;
#endif
#if !defined(HK_NO_INLINE) || \
	(!defined(HK_NO_KPROBE) && !defined(HK_NO_KRETPROBE))
	unsigned int i;
#endif
#ifndef HK_NO_INLINE
	bool wants_inline = false;
#endif
	int stub_ret = 0;
	int pin_ret = 0;
	int ret;

	if (!cfg) {
		return -EINVAL;
	}
	ret = hk_struct_in(in, sizeof(*in), cfg, cfg->size, sizeof(u32));
	if (ret) {
		return ret;
	}
	if (!in->name && !in->addr) {
		return -EINVAL;
	}
	if (in->mode == HK_HOOK_NONE) {
		in->mode = HK_HOOK_AUTO;
	}
	if (in->mode < HK_HOOK_INLINE || in->mode > HK_HOOK_AUTO) {
		return -EINVAL;
	}

	if (in->addr) {
		if (!hk_insn_addr_ok(in->addr)) {
			return -EINVAL;
		}
		addr = in->addr;
	} else {
		addr = hk_resolve(in->name);
		if (!addr) {
			return -ENODATA;
		}
	}

	ret = hk_hook_resolve_repl(in, &repl);
	if (ret) {
		return ret;
	}
	ret = hk_hook_build_candidates(in, cands, n_out);
	if (ret) {
		return ret;
	}

#ifndef HK_NO_INLINE
	for (i = 0; i < *n_out; i++) {
		if (cands[i] == HK_HOOK_INLINE) {
			wants_inline = true;
			break;
		}
	}
	if (wants_inline && !in->stub && in->stub_name &&
	    !(in->repl || in->repl_name || in->decide) &&
	    !(in->mode != HK_HOOK_AUTO &&
	      (in->pre || in->ret || in->entry))) {
		stub = hk_resolve(in->stub_name);
		if (stub && hk_insn_addr_ok(stub)) {
			in->stub = (void *)stub;
			in->stub_name = NULL;
		} else {
			stub_ret = -ENODATA;
		}
	}
#endif

#ifndef HK_NO_KPROBE
#ifndef HK_NO_KRETPROBE
	if (in->flags & HK_HOOK_F_PIN_MOD) {
		for (i = 0; i < *n_out; i++) {
			if (cands[i] != HK_HOOK_KPROBE) {
				continue;
			}
			pin_ret = hk_hook_pin_resolve();
			break;
		}
	}
#endif
#endif

	in->addr = addr;
	if (repl) {
		in->repl = (void *)repl;
		in->repl_name = NULL;
	}
	*addr_out = addr;
	*repl_out = repl;
	*stub_ret_out = stub_ret;
	*pin_ret_out = pin_ret;
	return 0;
}

static int hk_hook_prepare_cand(struct hk_hook *h,
				const struct hk_hook_cfg *in,
				enum hk_hook_mode cand, unsigned long addr,
				unsigned long repl, int stub_ret, int pin_ret)
{
	memset(h, 0, sizeof(*h));
	h->flags = in->flags;
	h->name = in->name;
	h->repl = repl;
	h->orig_out = in->orig_out;
	h->on_orig = in->on_orig;
	h->orig_arg = in->orig_arg;
	if (cand == HK_HOOK_INLINE && stub_ret) {
		return stub_ret;
	}
	if (cand == HK_HOOK_KPROBE && (in->flags & HK_HOOK_F_PIN_MOD) &&
	    pin_ret) {
		return pin_ret;
	}
	return hk_hook_prepare_mode(h, in, cand, addr, repl);
}

static int hk_hook_enable_locked(struct hk_hook *h)
{
	int ret = -EINVAL;

	if (!h) {
		return -EINVAL;
	}
	if (h->state == HK_HOOK_LIVE) {
		return 0;
	}
	if (h->state != HK_HOOK_PREPARED && h->state != HK_HOOK_DISABLED) {
		return -EINVAL;
	}

	if (h->mode == HK_HOOK_INLINE) {
#ifndef HK_NO_INLINE
		ret = hk_inline_enable(&h->u.in);
		if (ret && h->u.in.pending) {
			WRITE_ONCE(h->state, HK_HOOK_PENDING);
		}
#else
		ret = -EOPNOTSUPP;
#endif
	} else if (h->mode == HK_HOOK_KPROBE) {
#ifdef HK_NO_KPROBE
		ret = -EOPNOTSUPP;
#else
#ifndef HK_NO_KRETPROBE
		if (h->flags & HK_HOOK_F_PIN_MOD) {
			ret = hk_kretprobe_install_at(&h->u.kp.retp, h->repl,
						      hk_hook_pin_ret);
			if (ret) {
				return ret;
			}
		}
#endif
		/* arm gate before kprobe registration so immediate hits redirect */
		WRITE_ONCE(h->live_gate, true);
		smp_wmb();
		memset(&h->u.kp.kp, 0, sizeof(h->u.kp.kp));
		h->u.kp.kp.adjust = NULL;
		ret = hk_kprobe_install_at(&h->u.kp.kp, h->landed,
					   hk_hook_kp_pre);
		if (ret) {
			WRITE_ONCE(h->live_gate, false);
#ifndef HK_NO_KRETPROBE
			if (h->flags & HK_HOOK_F_PIN_MOD) {
				int rret;

				rret = hk_kretprobe_remove(&h->u.kp.retp);
				if (rret) {
					WRITE_ONCE(h->state, HK_HOOK_PENDING);
				}
			}
#endif
		}
#endif
	} else if (h->mode == HK_HOOK_KRETPROBE) {
#ifndef HK_NO_KRETPROBE
		memset(&h->u.krp, 0, sizeof(h->u.krp));
		h->u.krp.rp.maxactive = h->kp_maxactive;
		ret = hk_kretprobe_install_ex_at(&h->u.krp, h->landed,
						 h->kp_entry, h->kp_ret,
						 h->kp_data_size);
#else
		ret = -EOPNOTSUPP;
#endif
	}
	if (!ret) {
		WRITE_ONCE(h->state, HK_HOOK_LIVE);
	}
	return ret;
}

static int hk_hook_setup_locked(struct hk_hook *h,
				const struct hk_hook_cfg *in,
				const enum hk_hook_mode *cands,
				unsigned int n, unsigned long addr,
				unsigned long repl, int stub_ret,
				int pin_ret, bool enable)
{
	void *prev_orig = NULL;
	unsigned int i;
	int ret = -EOPNOTSUPP;

	hk_hook_ensure_exit();
	if (enable && in->orig_out) {
		prev_orig = READ_ONCE(*in->orig_out);
	}
	for (i = 0; i < n; i++) {
		ret = hk_hook_prepare_cand(h, in, cands[i], addr, repl,
					   stub_ret, pin_ret);
		if (!ret) {
			if (!enable) {
				break;
			}
			hk_hook_track(h);
			ret = hk_hook_enable_locked(h);
			if (!ret) {
				return 0;
			}
			if (READ_ONCE(h->state) == HK_HOOK_PENDING) {
				break;
			}
			hk_hook_free_locked(h);
		}
		if ((in->flags & HK_HOOK_F_NO_FALLBACK) ||
		    (in->mode != HK_HOOK_AUTO &&
		     !(in->flags & HK_HOOK_F_FALLBACK))) {
			break;
		}
	}
	if (!enable) {
		if (ret) {
			memset(h, 0, sizeof(*h));
			return ret;
		}
		hk_hook_track(h);
		return 0;
	}
	if (READ_ONCE(h->state) == HK_HOOK_PENDING) {
		return ret;
	}
	if (in->orig_out) {
		WRITE_ONCE(*in->orig_out, prev_orig);
		/* publish the restored original */
		smp_wmb();
	}
	return ret;
}

static int hk_hook_setup(struct hk_hook *h, const struct hk_hook_cfg *cfg,
			 bool enable)
{
	struct hk_hook_cfg in;
	enum hk_hook_mode cands[HK_HOOK_MAX_CANDS];
	unsigned int n;
	unsigned long addr;
	unsigned long repl;
	int stub_ret;
	int pin_ret;
	int ret;

	if (!h || !cfg) {
		return -EINVAL;
	}
	if (READ_ONCE(h->state) != HK_HOOK_IDLE) {
		return -EALREADY;
	}
	ret = hk_hook_resolve_cfg(cfg, &in, cands, &n, &addr, &repl,
				  &stub_ret, &pin_ret);
	if (ret) {
		return ret;
	}

	mutex_lock(&g_hook_ctl_lock);
	if (READ_ONCE(h->state) != HK_HOOK_IDLE) {
		ret = -EALREADY;
	} else {
		ret = hk_hook_setup_locked(h, &in, cands, n, addr, repl,
					   stub_ret, pin_ret, enable);
	}
	mutex_unlock(&g_hook_ctl_lock);
	return ret;
}

int hk_hook_prepare(struct hk_hook *h, const struct hk_hook_cfg *cfg)
{
	return hk_hook_setup(h, cfg, false);
}

int hk_hook_enable(struct hk_hook *h)
{
	int ret;

	mutex_lock(&g_hook_ctl_lock);
	ret = hk_hook_enable_locked(h);
	mutex_unlock(&g_hook_ctl_lock);
	return ret;
}

int hk_hook_install(struct hk_hook *h, const struct hk_hook_cfg *cfg)
{
	return hk_hook_setup(h, cfg, true);
}

static int hk_hook_disable_locked(struct hk_hook *h)
{
	int ret = 0;

	if (!h)
		return -EINVAL;
	if (h->state == HK_HOOK_DISABLED || h->state == HK_HOOK_PREPARED)
		return 0;
	if (h->state != HK_HOOK_LIVE && h->state != HK_HOOK_PENDING)
		return -EINVAL;

	if (h->mode == HK_HOOK_INLINE) {
#ifndef HK_NO_INLINE
		ret = hk_inline_disable(&h->u.in);
#else
		ret = -EOPNOTSUPP;
#endif
	} else if (h->mode == HK_HOOK_KPROBE) {
#ifndef HK_NO_KPROBE
		WRITE_ONCE(h->live_gate, false);
		ret = hk_kprobe_remove(&h->u.kp.kp);
#ifndef HK_NO_KRETPROBE
		if (!ret && (h->flags & HK_HOOK_F_PIN_MOD)) {
			/* unregister completion kretprobe only after inflight puts finish */
			ret = hk_hook_drain();
			if (!ret) {
				ret = hk_kretprobe_remove(&h->u.kp.retp);
			}
		}
#endif
#else
		ret = -EOPNOTSUPP;
#endif
	} else if (h->mode == HK_HOOK_KRETPROBE) {
#ifndef HK_NO_KRETPROBE
		ret = hk_kretprobe_remove(&h->u.krp);
#else
		ret = -EOPNOTSUPP;
#endif
	}

	if (ret) {
		WRITE_ONCE(h->state, HK_HOOK_PENDING);
		return ret;
	}
	WRITE_ONCE(h->state, HK_HOOK_DISABLED);
	return 0;
}

int hk_hook_disable(struct hk_hook *h)
{
	int ret;

	mutex_lock(&g_hook_ctl_lock);
	ret = hk_hook_disable_locked(h);
	mutex_unlock(&g_hook_ctl_lock);
	return ret;
}

static int hk_hook_free_locked(struct hk_hook *h)
{
	if (!h) {
		return -EINVAL;
	}
	if (h->state == HK_HOOK_LIVE || h->state == HK_HOOK_PENDING) {
		hk_notice(HK_NOTICE_FREE_BEFORE_DISABLE,
			  h->name ? h->name : "unnamed hook");
		return -EBUSY;
	}
	if (h->state == HK_HOOK_IDLE) {
		return 0;
	}

	if (h->mode == HK_HOOK_INLINE) {
#ifndef HK_NO_INLINE
		if (h->u.in.pending) {
			int ret;

			ret = hk_inline_remove(&h->u.in);
			if (ret) {
				WRITE_ONCE(h->state, HK_HOOK_PENDING);
				return ret;
			}
		} else {
			hk_inline_free(&h->u.in);
		}
#endif
	} else if (h->mode == HK_HOOK_KPROBE) {
#ifndef HK_NO_KPROBE
		if (!(h->flags & HK_HOOK_F_PIN_MOD)) {
			hk_wait_tasks_rcu();
		}
		xa_destroy(&h->tasks);
#endif
	}

	hk_hook_untrack(h);
	WRITE_ONCE(h->state, HK_HOOK_IDLE);
	return 0;
}

int hk_hook_free(struct hk_hook *h)
{
	int ret;

	mutex_lock(&g_hook_ctl_lock);
	ret = hk_hook_free_locked(h);
	mutex_unlock(&g_hook_ctl_lock);
	return ret;
}

static int hk_hook_remove_locked(struct hk_hook *h)
{
	int ret;

	if (!h) {
		return -EINVAL;
	}
	if (h->state == HK_HOOK_IDLE) {
		return 0;
	}
	ret = hk_hook_disable_locked(h);
	if (ret) {
		return ret;
	}
	return hk_hook_free_locked(h);
}

int hk_hook_remove(struct hk_hook *h)
{
	int ret;

	mutex_lock(&g_hook_ctl_lock);
	ret = hk_hook_remove_locked(h);
	mutex_unlock(&g_hook_ctl_lock);
	return ret;
}

unsigned int hk_hook_pending(void)
{
	struct hk_hook *h;
	unsigned int count = 0;

	mutex_lock(&g_hook_lock);
	list_for_each_entry(h, &g_hooks, track_list) {
		enum hk_hook_state state = READ_ONCE(h->state);

		if (state == HK_HOOK_LIVE || state == HK_HOOK_PENDING) {
			count++;
		}
	}
	mutex_unlock(&g_hook_lock);
	return count;
}

unsigned int hk_hook_inflight(void)
{
	return (unsigned int)atomic_read(&g_hook_inflight);
}

static void hk_hook_exit(void)
{
	struct hk_hook *h;
	struct hk_hook *tmp;

	mutex_lock(&g_hook_ctl_lock);
	list_for_each_entry_safe(h, tmp, &g_hooks, track_list) {
		(void)hk_hook_remove_locked(h);
	}
	mutex_unlock(&g_hook_ctl_lock);
}
