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

#define HK_HOOK_DRAIN_MS	100

static DEFINE_MUTEX(g_hook_lock);
static LIST_HEAD(g_hooks);
static atomic_t g_hook_inflight = ATOMIC_INIT(0);
static bool g_hook_exit_reg;

typedef bool (*hk_mod_get_fn)(struct module *mod);
typedef void (*hk_mod_put_fn)(struct module *mod);

static hk_mod_get_fn g_mod_get;
static hk_mod_put_fn g_mod_put;

static void hk_hook_exit(void);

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

static void hk_hook_publish_orig(const struct hk_hook_cfg *cfg,
				 unsigned long orig)
{
	if (cfg->orig_out) {
		WRITE_ONCE(*cfg->orig_out, (void *)orig);
		smp_wmb();
	}
	if (cfg->on_orig) {
		cfg->on_orig(orig, cfg->orig_arg);
		smp_wmb();
	}
}

#ifndef HK_NO_KPROBE
static int hk_hook_pin_resolve(void)
{
	if (!g_mod_get)
		g_mod_get = (hk_mod_get_fn)hk_resolve("try_module_get");
	if (!g_mod_put)
		g_mod_put = (hk_mod_put_fn)hk_resolve("module_put");
	if (!g_mod_get || !g_mod_put)
		return -ENODATA;
	return 0;
}

static __nocfi bool hk_hook_get_ref(void)
{
	if (!g_mod_get || !THIS_MODULE)
		return false;
	return g_mod_get(THIS_MODULE);
}

static __nocfi void hk_hook_put_ref(void)
{
	if (!g_mod_put || !THIS_MODULE)
		return;
	g_mod_put(THIS_MODULE);
}

#ifndef HK_NO_KRETPROBE
static int hk_hook_pin_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	(void)ri;
	(void)regs;
	atomic_dec(&g_hook_inflight);
	hk_hook_put_ref();
	return 0;
}
#endif

static bool hk_hook_task_enter(struct hk_hook *h)
{
	void *old;

	if (xa_load(&h->tasks, (unsigned long)current))
		return false;
	/* atomic alloc required inside kprobe breakpoint handler */
	old = xa_store(&h->tasks, (unsigned long)current, h, GFP_ATOMIC);
	return !xa_is_err(old);
}

static int hk_hook_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct hk_hook *h = container_of(p, struct hk_hook, u.kp.kp.kp);
	bool pinned = false;

	if (!READ_ONCE(h->live_gate))
		return 0;

	if (h->pre)
		return h->pre(p, regs);

	/* pin before marking task guard so unpinned tasks never bypass permanently */
	if (h->flags & HK_HOOK_F_PIN_MOD) {
		if (!hk_hook_get_ref())
			return 0;
		pinned = true;
	}

	if (h->flags & HK_HOOK_F_CALLER_GUARD) {
		if (within_module(hk_pac_strip(regs->regs[30]), THIS_MODULE)) {
			if (pinned)
				hk_hook_put_ref();
			return 0;
		}
	} else if (!(h->flags & HK_HOOK_F_NO_GUARD)) {
		if (!hk_hook_task_enter(h)) {
			if (pinned)
				hk_hook_put_ref();
			return 0;
		}
	}

	if (pinned)
		atomic_inc(&g_hook_inflight);
	hk_regs_redirect(regs, READ_ONCE(h->repl));
	return 1;
}

static int hk_hook_drain(void)
{
	unsigned int i;

	for (i = 0; i < HK_HOOK_DRAIN_MS; i++) {
		if (!atomic_read(&g_hook_inflight))
			return 0;
		msleep(1);
	}
	return -EBUSY;
}
#endif

void hk_hook_leave(struct hk_hook *h)
{
	if (!h || h->mode != HK_HOOK_KPROBE || !h->repl)
		return;
	if (h->flags & (HK_HOOK_F_CALLER_GUARD | HK_HOOK_F_NO_GUARD))
		return;
	xa_erase(&h->tasks, (unsigned long)current);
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
	bool has_inline_fn = !!(in->repl || in->repl_name || in->stub ||
				in->stub_name || in->decide);
	bool has_kprobe_fn = !!(in->repl || in->repl_name || in->pre);
	bool has_kret_fn = !!in->ret;

	switch (mode) {
	case HK_HOOK_INLINE:
#ifdef HK_NO_INLINE
		return false;
#else
		if (!has_inline_fn)
			return false;
		if (in->mode != HK_HOOK_AUTO &&
		    (in->pre || in->ret || in->entry))
			return false;
		if (info->route_ok && info->route.block_map)
			return false;
		if (!info->inline_ok)
			return false;
		if ((in->repl || in->repl_name) &&
		    !(in->flags & HK_HOOK_F_ALLOW_PAC) &&
		    (info->entry_flags & HK_ENTRY_F_PAC))
			return false;
		return true;
#endif
	case HK_HOOK_KPROBE:
#ifdef HK_NO_KPROBE
		return false;
#else
		if (!has_kprobe_fn)
			return false;
		if (in->mode != HK_HOOK_AUTO &&
		    (in->ret || in->entry || in->decide ||
		     in->stub || in->stub_name))
			return false;
		return info->kp_state == HK_KPROBE_OK;
#endif
	case HK_HOOK_KRETPROBE:
#ifdef HK_NO_KRETPROBE
		return false;
#else
		if (!has_kret_fn)
			return false;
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
		ret = in->pick(&info, &chosen, in->pick_arg);
		if (ret)
			return ret;
		if (chosen <= HK_HOOK_NONE || chosen >= HK_HOOK_AUTO)
			return -EINVAL;
		cands[n++] = chosen;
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

		if (order[i] == HK_HOOK_NONE || order[i] == HK_HOOK_AUTO)
			continue;
		for (j = 0; j < n; j++) {
			if (cands[j] == order[i])
				dup = true;
		}
		if (dup)
			continue;
		if (!in->pick && hk_hook_mode_eligible(in, &info, order[i]))
			cands[n++] = order[i];
		else if (in->pick && (in->flags & HK_HOOK_F_FALLBACK))
			cands[n++] = order[i];
	}

	if (!n)
		return -EOPNOTSUPP;
	*count_out = n;
	return 0;
}

static int hk_hook_prepare_inline(struct hk_hook *h,
				  const struct hk_hook_cfg *in)
{
#ifdef HK_NO_INLINE
	(void)h;
	(void)in;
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
	if (in->flags & HK_HOOK_F_AUTO_KCFI)
		icfg.flags |= HK_INLINE_F_AUTO_KCFI;

	icfg.sym = in->name;
	icfg.addr = in->addr;
	icfg.wrapper_sym = in->repl_name;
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
	h->state = HK_HOOK_PREPARED;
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
	if ((in->flags & HK_HOOK_F_PIN_MOD)) {
#ifdef HK_NO_KRETPROBE
		return -EOPNOTSUPP;
#else
		int ret;

		if (!repl)
			return -EINVAL;
		ret = hk_hook_pin_resolve();
		if (ret)
			return ret;
#endif
	}

	if (in->adjust) {
		int ret = in->adjust(addr, in->adjust_arg, &landed);

		if (ret)
			return ret;
		if (!hk_insn_addr_ok(landed))
			return -EINVAL;
	}

	xa_init(&h->tasks);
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
	h->state = HK_HOOK_PREPARED;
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
	h->state = HK_HOOK_PREPARED;
	return 0;
#endif
}

static int hk_hook_prepare_mode(struct hk_hook *h, const struct hk_hook_cfg *in,
				enum hk_hook_mode mode, unsigned long addr,
				unsigned long repl)
{
	if (mode == HK_HOOK_INLINE)
		return hk_hook_prepare_inline(h, in);
	if (mode == HK_HOOK_KPROBE)
		return hk_hook_prepare_kprobe(h, in, addr, repl);
	if (mode == HK_HOOK_KRETPROBE)
		return hk_hook_prepare_kretprobe(h, in, addr);
	return -EINVAL;
}

int hk_hook_prepare(struct hk_hook *h, const struct hk_hook_cfg *cfg)
{
	struct hk_hook_cfg in;
	enum hk_hook_mode cands[4];
	unsigned int n = 0;
	unsigned int i;
	unsigned long addr = 0;
	unsigned long repl = 0;
	int ret;

	if (!h || !cfg)
		return -EINVAL;
	if (h->state != HK_HOOK_IDLE)
		return -EALREADY;

	ret = hk_struct_in(&in, sizeof(in), cfg, cfg->size, sizeof(u32));
	if (ret)
		return ret;
	if (!in.name && !in.addr)
		return -EINVAL;
	if (in.mode == HK_HOOK_NONE)
		in.mode = HK_HOOK_AUTO;
	if (in.mode < HK_HOOK_INLINE || in.mode > HK_HOOK_AUTO)
		return -EINVAL;

	if (in.addr) {
		if (!hk_insn_addr_ok(in.addr))
			return -EINVAL;
		addr = in.addr;
	} else {
		addr = hk_resolve(in.name);
		if (!addr)
			return -ENODATA;
	}

	ret = hk_hook_resolve_repl(&in, &repl);
	if (ret)
		return ret;

	ret = hk_hook_build_candidates(&in, cands, &n);
	if (ret)
		return ret;

	ret = -EOPNOTSUPP;
	for (i = 0; i < n; i++) {
		memset(h, 0, sizeof(*h));
		h->flags = in.flags;
		h->name = in.name;
		h->repl = repl;
		h->orig_out = in.orig_out;
		h->on_orig = in.on_orig;
		h->orig_arg = in.orig_arg;
		ret = hk_hook_prepare_mode(h, &in, cands[i], addr, repl);
		if (!ret)
			break;
		if (!(in.flags & HK_HOOK_F_FALLBACK) && in.mode != HK_HOOK_AUTO)
			break;
	}
	if (ret) {
		memset(h, 0, sizeof(*h));
		return ret;
	}

	hk_hook_ensure_exit();
	hk_hook_track(h);
	return 0;
}

int hk_hook_enable(struct hk_hook *h)
{
	int ret = -EINVAL;

	if (!h)
		return -EINVAL;
	if (h->state == HK_HOOK_LIVE)
		return 0;
	if (h->state != HK_HOOK_PREPARED && h->state != HK_HOOK_DISABLED)
		return -EINVAL;

	if (h->mode == HK_HOOK_INLINE) {
#ifndef HK_NO_INLINE
		ret = hk_inline_enable(&h->u.in);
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
			if (ret)
				return ret;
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
			if (h->flags & HK_HOOK_F_PIN_MOD)
				hk_kretprobe_remove(&h->u.kp.retp);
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
	if (!ret)
		h->state = HK_HOOK_LIVE;
	return ret;
}

int hk_hook_install(struct hk_hook *h, const struct hk_hook_cfg *cfg)
{
	struct hk_hook_cfg in;
	enum hk_hook_mode cands[4];
	unsigned int n = 0;
	unsigned int i;
	unsigned long addr = 0;
	unsigned long repl = 0;
	int ret;

	if (!h || !cfg)
		return -EINVAL;
	if (h->state != HK_HOOK_IDLE)
		return -EALREADY;

	ret = hk_struct_in(&in, sizeof(in), cfg, cfg->size, sizeof(u32));
	if (ret)
		return ret;
	if (!in.name && !in.addr)
		return -EINVAL;
	if (in.mode == HK_HOOK_NONE)
		in.mode = HK_HOOK_AUTO;
	if (in.mode < HK_HOOK_INLINE || in.mode > HK_HOOK_AUTO)
		return -EINVAL;

	if (in.addr) {
		if (!hk_insn_addr_ok(in.addr))
			return -EINVAL;
		addr = in.addr;
	} else {
		addr = hk_resolve(in.name);
		if (!addr)
			return -ENODATA;
	}
	ret = hk_hook_resolve_repl(&in, &repl);
	if (ret)
		return ret;

	ret = hk_hook_build_candidates(&in, cands, &n);
	if (ret)
		return ret;

	hk_hook_ensure_exit();

	ret = -EOPNOTSUPP;
	for (i = 0; i < n; i++) {
		memset(h, 0, sizeof(*h));
		h->flags = in.flags;
		h->name = in.name;
		h->repl = repl;
		h->orig_out = in.orig_out;
		h->on_orig = in.on_orig;
		h->orig_arg = in.orig_arg;

		ret = hk_hook_prepare_mode(h, &in, cands[i], addr, repl);
		if (!ret) {
			hk_hook_track(h);
			ret = hk_hook_enable(h);
			if (!ret)
				return 0;
			hk_hook_free(h);
		}
		if (in.mode != HK_HOOK_AUTO &&
		    !(in.flags & HK_HOOK_F_FALLBACK))
			break;
	}
	return ret;
}

int hk_hook_disable(struct hk_hook *h)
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
			if (!ret)
				ret = hk_kretprobe_remove(&h->u.kp.retp);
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
		h->state = HK_HOOK_PENDING;
		return ret;
	}
	h->state = HK_HOOK_DISABLED;
	return 0;
}

int hk_hook_free(struct hk_hook *h)
{
	if (!h)
		return -EINVAL;
	if (h->state == HK_HOOK_LIVE) {
		hk_notice(HK_NOTICE_FREE_BEFORE_DISABLE,
			  h->name ? h->name : "unnamed hook");
		return -EBUSY;
	}
	if (h->state == HK_HOOK_IDLE)
		return 0;

	if (h->mode == HK_HOOK_INLINE) {
#ifndef HK_NO_INLINE
		hk_inline_free(&h->u.in);
#endif
	} else if (h->mode == HK_HOOK_KPROBE) {
#ifndef HK_NO_KPROBE
		if (!(h->flags & HK_HOOK_F_PIN_MOD))
			hk_wait_tasks_rcu();
		xa_destroy(&h->tasks);
#endif
	}

	hk_hook_untrack(h);
	h->state = HK_HOOK_IDLE;
	return 0;
}

int hk_hook_remove(struct hk_hook *h)
{
	int ret;

	if (!h)
		return -EINVAL;
	if (h->state == HK_HOOK_IDLE)
		return 0;
	ret = hk_hook_disable(h);
	if (ret)
		return ret;
	return hk_hook_free(h);
}

unsigned int hk_hook_pending(void)
{
	struct hk_hook *h;
	unsigned int count = 0;

	mutex_lock(&g_hook_lock);
	list_for_each_entry(h, &g_hooks, track_list) {
		if (h->state == HK_HOOK_LIVE || h->state == HK_HOOK_PENDING)
			count++;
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
	LIST_HEAD(work);

	mutex_lock(&g_hook_lock);
	list_splice_init(&g_hooks, &work);
	mutex_unlock(&g_hook_lock);

	list_for_each_entry_safe(h, tmp, &work, track_list) {
		list_del(&h->track_list);
		h->tracked = false;
		if (!hk_hook_remove(h))
			continue;
		mutex_lock(&g_hook_lock);
		if (!h->tracked) {
			list_add_tail(&h->track_list, &g_hooks);
			h->tracked = true;
		}
		mutex_unlock(&g_hook_lock);
	}
}
