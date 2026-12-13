// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/mutex.h>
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
static atomic_t g_redir_stuck = ATOMIC_INIT(0);

#ifndef HK_NO_COMPAT
static DEFINE_MUTEX(g_redir_ctl_lock);

#if !defined(HK_NO_KPROBE) && !defined(HK_NO_KRETPROBE)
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
	if (!hk_resolve("unregister_kretprobe")) {
		return -ENODATA;
	}
	if (!g_module_get) {
		g_module_get = (module_get_fn)hk_resolve("try_module_get");
	}
	if (!g_module_put) {
		g_module_put = (module_put_fn)hk_resolve("module_put");
	}
	if (!g_module_get || !g_module_put) {
		return -ENODATA;
	}
	return 0;
}

static __nocfi noinline bool hk_redir_get_ref(void)
{
	if (!g_module_get || !THIS_MODULE) {
		return false;
	}
	return g_module_get(THIS_MODULE);
}

static __nocfi noinline void hk_redir_put_ref(void)
{
	if (!g_module_put || !THIS_MODULE) {
		return;
	}
	g_module_put(THIS_MODULE);
}
#endif

static void hk_redir_stuck(struct hk_redir *r)
{
	if (!r->pending) {
		r->pending = true;
		atomic_inc(&g_redir_stuck);
	}
}

#if !defined(HK_NO_INLINE) || !defined(HK_NO_KPROBE)
static void hk_redir_unstuck(struct hk_redir *r)
{
	if (r->pending) {
		r->pending = false;
		atomic_dec_if_positive(&g_redir_stuck);
	}
}
#endif

#ifndef HK_NO_KPROBE
#ifndef HK_NO_KRETPROBE
static int hk_redir_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	(void)ri;
	(void)regs;
	hk_redir_put_ref();
	/* finish the module put before publishing zero inflight calls */
	smp_mb__before_atomic();
	atomic_dec(&g_redir_inflight);
	return 0;
}
#endif

static int hk_redir_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct hk_redir *r = container_of(p, struct hk_redir, u.kprobe.kp);
#ifndef HK_NO_KRETPROBE
	bool pinned = false;
#endif

	if (!READ_ONCE(r->live)) {
		return 0;
	}

#ifndef HK_NO_KRETPROBE
	if (r->pin) {
		if (!hk_redir_get_ref()) {
			return 0;
		}
		pinned = true;
	}
#endif

	if (r->guard == HK_REDIR_GUARD_CALLER) {
		if (within_module(hk_pac_strip(regs->regs[HK_REG_LR]),
				  THIS_MODULE)) {
			goto out;
		}
	} else if (!hk_redir_guard_enter(r)) {
		goto out;
	}

#ifndef HK_NO_KRETPROBE
	if (pinned) {
		atomic_inc(&g_redir_inflight);
	}
#endif
	hk_regs_redirect(regs, READ_ONCE(r->repl));
	return 1;

out:
#ifndef HK_NO_KRETPROBE
	if (pinned) {
		hk_redir_put_ref();
	}
#endif
	return 0;
}
#endif

bool hk_redir_guard_enter(struct hk_redir *r)
{
	unsigned long flags;
	int err;

	if (!r || !READ_ONCE(r->live))
		return false;
	if (r->guard != HK_REDIR_GUARD_TASK)
		return true;
	xa_lock_irqsave(&r->tasks, flags);
	err = __xa_insert(&r->tasks, (unsigned long)current, r, GFP_ATOMIC);
	xa_unlock_irqrestore(&r->tasks, flags);
	return err == 0;
}

void hk_redir_leave(struct hk_redir *r)
{
	unsigned long flags;

	if (!r || r->guard != HK_REDIR_GUARD_TASK) {
		return;
	}
	/*
	 * Android 5.10 GKI trims __xa_erase out of KMI; xa_erase is
	 * exported, so disable local irqs around it to preserve irq safety.
	 */
	local_irq_save(flags);
	xa_erase(&r->tasks, (unsigned long)current);
	local_irq_restore(flags);
}

#if !defined(HK_NO_KPROBE) && !defined(HK_NO_KRETPROBE)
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
#endif

static int hk_redir_install_at_locked(struct hk_redir *r, unsigned long addr,
				      unsigned long repl,
				      enum hk_redir_how how)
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

	if (!r || !addr || !repl) {
		return -EINVAL;
	}
	if (READ_ONCE(r->live) || r->pending) {
		return -EALREADY;
	}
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
	xa_init_flags(&r->tasks, XA_FLAGS_LOCK_IRQ);

#ifndef HK_NO_KRETPROBE
	if (pin) {
		ret = hk_redir_pin_resolve();
		if (ret) {
			xa_destroy(&r->tasks);
			return ret;
		}
		ret = hk_kretprobe_install_at(&r->retprobe, repl, hk_redir_ret);
		if (ret) {
			xa_destroy(&r->tasks);
			return ret;
		}
	}
#endif

	WRITE_ONCE(r->live, true);
	smp_wmb();
	r->u.kprobe.adjust = adjust;
	r->u.kprobe.arg = adjust_arg;
	ret = hk_kprobe_install_at(&r->u.kprobe, addr, hk_redir_pre);
	if (ret) {
		WRITE_ONCE(r->live, false);
#ifndef HK_NO_KRETPROBE
		if (pin) {
			int rret;

			rret = hk_kretprobe_remove(&r->retprobe);
			if (rret) {
				hk_redir_stuck(r);
				return ret;
			}
		}
#endif
		xa_destroy(&r->tasks);
		return ret;
	}
	return 0;
#endif
}

int hk_redir_install_at(struct hk_redir *r, unsigned long addr,
			unsigned long repl, enum hk_redir_how how)
{
	int ret;

	mutex_lock(&g_redir_ctl_lock);
	ret = hk_redir_install_at_locked(r, addr, repl, how);
	mutex_unlock(&g_redir_ctl_lock);
	return ret;
}

static int hk_redir_install_locked(struct hk_redir *r, const char *sym,
				   const char *repl_sym,
				   enum hk_redir_how how)
{
	unsigned long addr;
	unsigned long repl;
	int ret;

	if (!r || !sym || !repl_sym) {
		return -EINVAL;
	}
	if (READ_ONCE(r->live) || r->pending) {
		return -EALREADY;
	}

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
		WRITE_ONCE(r->live, true);
		smp_wmb();
		ret = hk_inline_enable(&r->u.text);
		if (ret) {
			if (r->u.text.pending) {
				hk_redir_stuck(r);
				WRITE_ONCE(r->live, false);
				return ret;
			}
			WRITE_ONCE(r->live, false);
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

	ret = hk_redir_install_at_locked(r, addr, repl, how);
	if (ret)
		return ret;
	r->name = sym;
	return 0;
}

int hk_redir_install(struct hk_redir *r, const char *sym, const char *repl_sym,
		     enum hk_redir_how how)
{
	int ret;

	mutex_lock(&g_redir_ctl_lock);
	ret = hk_redir_install_locked(r, sym, repl_sym, how);
	mutex_unlock(&g_redir_ctl_lock);
	return ret;
}

static int hk_redir_remove_locked(struct hk_redir *r)
{
#if !defined(HK_NO_INLINE) || !defined(HK_NO_KPROBE)
	int ret;
#endif

	if (!r || (!r->live && !r->pending)) {
		return -EINVAL;
	}

	hk_redir_stuck(r);
	WRITE_ONCE(r->live, false);

	if (r->how == HK_REDIR_TEXT) {
#ifdef HK_NO_INLINE
		return -EOPNOTSUPP;
#else
		ret = hk_inline_remove(&r->u.text);
		if (ret) {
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
		return ret;
	}

	if (r->pin) {
#ifndef HK_NO_KRETPROBE
		ret = hk_redir_drain();
		if (!ret) {
			ret = hk_kretprobe_remove(&r->retprobe);
		}
		if (ret) {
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

int hk_redir_remove(struct hk_redir *r)
{
	int ret;

	mutex_lock(&g_redir_ctl_lock);
	ret = hk_redir_remove_locked(r);
	mutex_unlock(&g_redir_ctl_lock);
	return ret;
}
#endif

unsigned int hk_redir_pending(void)
{
	return (unsigned int)atomic_read(&g_redir_stuck);
}

unsigned int hk_redir_inflight(void)
{
	return (unsigned int)atomic_read(&g_redir_inflight);
}
