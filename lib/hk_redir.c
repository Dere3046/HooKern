// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/types.h>
#include <linux/xarray.h>

#include "hk.h"
#include "hk_inline.h"
#include "hk_kprobe.h"
#include "hk_kretprobe.h"
#include "hk_redir.h"

/* how long a remove waits for the calls inside a replacement to come back */
#define HK_REDIR_DRAIN_MS 100

/*
 * the calls inside a replacement and the reference they hold belong to the module
 * this library was built into, not to one hook: the module is what must not be
 * freed, and every hook of a module protects the same one
 */
static atomic_t g_redir_inflight = ATOMIC_INIT(0);
static unsigned int g_redir_stuck;

/*
 * resolved once, at install time and in process context: a kallsyms walk from a
 * breakpoint handler would be a walk on every redirected call
 */
typedef bool (*module_get_fn)(struct module *mod);
typedef void (*module_put_fn)(struct module *mod);

static module_get_fn g_module_get;
static module_put_fn g_module_put;

static int hk_redir_pin_resolve(void)
{
	if (!g_module_get)
		g_module_get = (module_get_fn)hk_resolve("try_module_get");
	if (!g_module_put)
		g_module_put = (module_put_fn)hk_resolve("module_put");
	if (!g_module_get || !g_module_put)
		return -ENODATA;
	return 0;
}

static __nocfi bool hk_redir_get_ref(void)
{
	if (!g_module_get || !THIS_MODULE)
		return false;
	return g_module_get(THIS_MODULE);
}

static __nocfi void hk_redir_put_ref(void)
{
	if (!g_module_put || !THIS_MODULE)
		return;
	g_module_put(THIS_MODULE);
}

static void hk_redir_stuck(struct hk_redir *r)
{
	if (!r->pending) {
		r->pending = true;
		g_redir_stuck++;
	}
}

static void hk_redir_unstuck(struct hk_redir *r)
{
	if (r->pending) {
		r->pending = false;
		if (g_redir_stuck)
			g_redir_stuck--;
	}
}

#ifndef HK_NO_COMPAT
#ifndef HK_NO_KPROBE
static int hk_redir_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	(void)ri;
	(void)regs;
	atomic_dec(&g_redir_inflight);
	hk_redir_put_ref();
	return 0;
}

static int hk_redir_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct hk_redir *r = container_of(p, struct hk_redir, u.kprobe.kp);
	bool pinned = false;

	if (!READ_ONCE(r->live))
		return 0;

	if (r->pin) {
		if (!hk_redir_get_ref())
			return 0;
		pinned = true;
	}

	if (r->guard == HK_REDIR_GUARD_CALLER) {
		if (within_module(hk_pac_strip(regs->regs[30]), THIS_MODULE)) {
			if (pinned)
				hk_redir_put_ref();
			return 0;
		}
	} else if (!hk_redir_guard_enter(r)) {
		if (pinned)
			hk_redir_put_ref();
		return 0;
	}

	if (pinned)
		atomic_inc(&g_redir_inflight);
	hk_regs_redirect(regs, READ_ONCE(r->repl));
	return 1;
}
#endif

bool hk_redir_guard_enter(struct hk_redir *r)
{
	void *old;

	if (!r || !READ_ONCE(r->live))
		return false;
	if (r->guard != HK_REDIR_GUARD_TASK)
		return true;
	if (xa_load(&r->tasks, (unsigned long)current))
		return false;
	old = xa_store(&r->tasks, (unsigned long)current, r, GFP_ATOMIC);
	return !xa_is_err(old);
}

void hk_redir_leave(struct hk_redir *r)
{
	if (!r || r->guard != HK_REDIR_GUARD_TASK)
		return;
	xa_erase(&r->tasks, (unsigned long)current);
}

static int hk_redir_drain(void)
{
	unsigned int i;

	for (i = 0; i < HK_REDIR_DRAIN_MS; i++) {
		if (!atomic_read(&g_redir_inflight))
			return 0;
		msleep(1);
	}
	return -EBUSY;
}

int hk_redir_install_at(struct hk_redir *r, unsigned long addr,
			unsigned long repl, enum hk_redir_how how)
{
#ifdef HK_NO_KPROBE
	(void)r;
	(void)addr;
	(void)repl;
	(void)how;
	return -EOPNOTSUPP;
#else
	enum hk_redir_guard guard;
	hk_probe_adjust_fn adjust;
	void *adjust_arg;
	bool pin;
	int ret;

	if (!r || !addr || !repl)
		return -EINVAL;
	if (!hk_insn_addr_ok(addr) || !hk_insn_addr_ok(repl))
		return -EINVAL;
	if (how != HK_REDIR_KPROBE)
		return -EOPNOTSUPP;
	if (r->guard != HK_REDIR_GUARD_TASK && r->guard != HK_REDIR_GUARD_CALLER)
		return -EINVAL;
#ifdef HK_NO_KRETPROBE
	if (r->pin)
		return -EOPNOTSUPP;
#endif

	pin = r->pin;
	guard = r->guard;
	adjust = r->adjust;
	adjust_arg = r->adjust_arg;

	memset(r, 0, sizeof(*r));
	r->how = how;
	r->guard = guard;
	r->pin = pin;
	r->adjust = adjust;
	r->adjust_arg = adjust_arg;
	r->addr = addr;
	r->orig = addr;
	r->repl = repl;
	xa_init(&r->tasks);

#ifndef HK_NO_KRETPROBE
	if (pin) {
		ret = hk_redir_pin_resolve();
		if (ret)
			return ret;
		ret = hk_kretprobe_install_at(&r->retprobe, repl, hk_redir_ret);
		if (ret)
			return ret;
	}
#endif

	r->live = true;
	smp_wmb();
	r->u.kprobe.adjust = adjust;
	r->u.kprobe.arg = adjust_arg;
	ret = hk_kprobe_install_at(&r->u.kprobe, addr, hk_redir_pre);
	if (ret) {
		r->live = false;
#ifndef HK_NO_KRETPROBE
		if (pin)
			hk_kretprobe_remove(&r->retprobe);
#endif
		xa_destroy(&r->tasks);
		return ret;
	}
	return 0;
#endif
}

int hk_redir_install(struct hk_redir *r, const char *sym, const char *repl_sym,
		     enum hk_redir_how how)
{
	unsigned long addr;
	unsigned long repl;
	int ret;

	if (!r || !sym || !repl_sym)
		return -EINVAL;

	if (how == HK_REDIR_TEXT) {
#ifdef HK_NO_INLINE
		return -EOPNOTSUPP;
#else
		enum hk_inline_ret_mode ret_mode = r->ret_mode;
		struct hk_inline_cfg icfg;

		if (r->pin || r->guard != HK_REDIR_GUARD_TASK)
			return -EOPNOTSUPP;
		if (ret_mode < HK_INLINE_RET_DEFAULT || ret_mode > HK_INLINE_BR_X17)
			return -EINVAL;

		memset(r, 0, sizeof(*r));
		r->how = how;
		r->ret_mode = ret_mode;
		r->name = sym;
		r->repl = hk_resolve(repl_sym);
		if (!r->repl)
			return -ENOENT;

		memset(&icfg, 0, sizeof(icfg));
		icfg.size = sizeof(icfg);
		icfg.sym = sym;
		icfg.wrapper_sym = repl_sym;
		icfg.ret_mode = ret_mode;
		ret = hk_inline_prepare(&r->u.text, &icfg);
		if (ret)
			return ret;

		r->addr = r->u.text.addr;
		r->orig = r->u.text.orig;
		r->live = true;
		smp_wmb();
		ret = hk_inline_enable(&r->u.text);
		if (ret) {
			r->live = false;
			r->orig = 0;
			r->addr = 0;
			hk_inline_free(&r->u.text);
			return ret;
		}
		return 0;
#endif
	}

	addr = hk_resolve(sym);
	if (!addr)
		return -ENOENT;
	repl = hk_resolve(repl_sym);
	if (!repl)
		return -ENOENT;

	ret = hk_redir_install_at(r, addr, repl, how);
	if (ret)
		return ret;
	r->name = sym;
	return 0;
}

int hk_redir_remove(struct hk_redir *r)
{
	int ret;

	if (!r || (!r->live && !r->pending))
		return -EINVAL;

	WRITE_ONCE(r->live, false);

	if (r->how == HK_REDIR_TEXT) {
#ifdef HK_NO_INLINE
		return -EOPNOTSUPP;
#else
		ret = hk_inline_remove(&r->u.text);
		if (ret) {
			hk_redir_stuck(r);
			return ret;
		}
		hk_redir_unstuck(r);
		return 0;
#endif
	}

#ifdef HK_NO_KPROBE
	return -EOPNOTSUPP;
#else
	ret = hk_kprobe_remove(&r->u.kprobe);
	if (ret) {
		hk_redir_stuck(r);
		return ret;
	}

	if (r->pin) {
#ifndef HK_NO_KRETPROBE
		ret = hk_redir_drain();
		if (!ret)
			ret = hk_kretprobe_remove(&r->retprobe);
		if (ret) {
			hk_redir_stuck(r);
			return ret;
		}
#endif
	} else {
		hk_wait_tasks_rcu();
	}

	xa_destroy(&r->tasks);
	hk_redir_unstuck(r);
	return 0;
#endif
}
#endif

unsigned int hk_redir_pending(void)
{
	return READ_ONCE(g_redir_stuck);
}

unsigned int hk_redir_inflight(void)
{
	return (unsigned int)atomic_read(&g_redir_inflight);
}
