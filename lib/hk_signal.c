// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "hk.h"
#include "hk_kprobe.h"
#include "hk_signal.h"

#define HK_SIGNAL_FIRE_MAX 8

static LIST_HEAD(g_signal_rules);
static DEFINE_SPINLOCK(g_signal_lock);

static struct hk_kprobe g_signal_kp;
static bool g_signal_armed;
static unsigned int g_signal_sig_arg;
static unsigned int g_signal_regs_arg = 3;
static const char *g_signal_sym = "setup_rt_frame";
static bool g_signal_exit_reg;

static struct hk_exit_ops g_signal_exit_ops = {
	.exit = hk_signal_exit,
	.pending = hk_signal_pending,
};

static void hk_signal_ensure_exit(void)
{
	if (g_signal_exit_reg)
		return;
	g_signal_exit_reg = true;
	hk_exit_register(&g_signal_exit_ops);
}

int hk_signal_add(struct hk_signal_rule *rule,
		  const struct hk_signal_rule_cfg *cfg)
{
	struct hk_signal_rule_cfg in;
	struct hk_signal_rule *ent;
	unsigned long flags;
	int ret;

	if (!rule || !cfg)
		return -EINVAL;
	if (rule->active)
		return -EALREADY;

	ret = hk_struct_in(&in, sizeof(in), cfg, cfg->size, sizeof(u32));
	if (ret)
		return ret;
	if (!in.fn || in.end <= in.start)
		return -EINVAL;
	if (!hk_insn_addr_ok(in.start) || !hk_insn_addr_ok(in.end))
		return -EINVAL;

	hk_signal_ensure_exit();

	spin_lock_irqsave(&g_signal_lock, flags);
	list_for_each_entry(ent, &g_signal_rules, list) {
		if (ent == rule) {
			spin_unlock_irqrestore(&g_signal_lock, flags);
			return -EALREADY;
		}
		if (in.start < ent->end && ent->start < in.end) {
			unsigned long other = ent->start;

			spin_unlock_irqrestore(&g_signal_lock, flags);
			hk_log(HK_LOG_WARN,
			       "signal range 0x%lx conflicts with 0x%lx\n",
			       in.start, other);
			return -EEXIST;
		}
	}
	rule->start = in.start;
	rule->end = in.end;
	rule->fn = in.fn;
	rule->priv = in.priv;
	rule->active = true;
	list_add(&rule->list, &g_signal_rules);
	spin_unlock_irqrestore(&g_signal_lock, flags);
	return 0;
}

int hk_signal_remove(struct hk_signal_rule *rule)
{
	struct hk_signal_rule *ent;
	unsigned long flags;
	bool removed = false;

	if (!rule)
		return -EINVAL;

	spin_lock_irqsave(&g_signal_lock, flags);
	list_for_each_entry(ent, &g_signal_rules, list) {
		if (ent != rule)
			continue;
		list_del(&ent->list);
		ent->active = false;
		removed = true;
		break;
	}
	spin_unlock_irqrestore(&g_signal_lock, flags);

	return removed ? 0 : -ENOENT;
}

struct hk_signal_target {
	hk_signal_fn fn;
	void *priv;
};

static int hk_signal_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct hk_signal_target fire[HK_SIGNAL_FIRE_MAX];
	struct hk_signal_rule *ent;
	struct pt_regs *user;
	unsigned long flags;
	unsigned long pc;
	unsigned int count = 0;
	unsigned int i;
	int signal;

	(void)p;
	/* setup_rt_frame passes interrupted user pt_regs in caller arg slot */
	user = (struct pt_regs *)hk_regs_arg(regs, g_signal_regs_arg);
	if (!user || !hk_addr_valid((unsigned long)user))
		return 0;
	pc = hk_regs_ip(user);
	signal = (int)hk_regs_arg(regs, g_signal_sig_arg);

	/* collect matching callbacks under lock so handlers may unregister unlocked */
	spin_lock_irqsave(&g_signal_lock, flags);
	list_for_each_entry(ent, &g_signal_rules, list) {
		if (pc < ent->start || pc >= ent->end)
			continue;
		if (count >= HK_SIGNAL_FIRE_MAX) {
			pr_warn_once("[lkmhook] sighook over %d hits in one delivery\n",
				     HK_SIGNAL_FIRE_MAX);
			break;
		}
		fire[count].fn = ent->fn;
		fire[count].priv = ent->priv;
		count++;
	}
	spin_unlock_irqrestore(&g_signal_lock, flags);

	for (i = 0; i < count; i++) {
		struct hk_signal_ctx ctx;

		ctx.signal = signal;
		ctx.pc = pc;
		ctx.regs = user;
		ctx.priv = fire[i].priv;
		fire[i].fn(&ctx);
	}
	return 0;
}

int hk_signal_inspect(const char *sym, unsigned long addr,
		      struct hk_signal_info *out)
{
	struct hk_signal_info tmp;
	u32 out_sz;
	const char *target_sym = sym ? sym : "setup_rt_frame";

	if (!out)
		return -EINVAL;
	out_sz = out->size ? out->size : (u32)sizeof(*out);
	if (out_sz < sizeof(u32))
		return -EINVAL;

	memset(&tmp, 0, sizeof(tmp));
	tmp.size = min_t(u32, out_sz, sizeof(tmp));
	tmp.armed = g_signal_armed;

	if (!addr)
		addr = hk_resolve(target_sym);
	tmp.addr = addr;
	if (addr && hk_insn_addr_ok(addr)) {
		tmp.resolved = true;
		if (!copy_from_kernel_nofault(tmp.insns, (const void *)addr,
					      sizeof(tmp.insns))) {
			tmp.readable = true;
			tmp.has_pad = hk_insn_is_pad(tmp.insns[0]);
		}
	}
	memcpy(out, &tmp, tmp.size);
	return 0;
}

int hk_signal_install(const struct hk_signal_cfg *cfg)
{
	struct hk_signal_cfg in;
	struct hk_signal_info info;
	const char *sym;
	int ret;

	if (g_signal_armed)
		return 0;

	memset(&in, 0, sizeof(in));
	in.size = sizeof(in);
	if (cfg) {
		ret = hk_struct_in(&in, sizeof(in), cfg, cfg->size, sizeof(u32));
		if (ret)
			return ret;
	}
	if (in.sig_arg >= 8 || (in.regs_arg_set && in.regs_arg >= 8))
		return -EINVAL;

	sym = in.target_sym ? in.target_sym : "setup_rt_frame";
	g_signal_sym = sym;
	g_signal_sig_arg = in.sig_arg;
	g_signal_regs_arg = in.regs_arg_set ? in.regs_arg : 3;

	memset(&info, 0, sizeof(info));
	info.size = sizeof(info);
	if (!hk_signal_inspect(sym, in.target_addr, &info)) {
		if (!info.resolved)
			hk_log(HK_LOG_INFO, "signal %s unresolved\n", sym);
		else if (!info.readable)
			hk_log(HK_LOG_INFO, "signal %s unreadable\n", sym);
		else
			hk_log(HK_LOG_INFO,
			       "signal %s 0x%lx entry %08x %08x\n",
			       sym, info.addr, info.insns[0], info.insns[1]);
	}

	g_signal_kp.adjust = in.adjust;
	g_signal_kp.arg = in.adjust_arg;
	if (in.target_addr)
		ret = hk_kprobe_install_at(&g_signal_kp, in.target_addr,
					   hk_signal_pre);
	else
		ret = hk_kprobe_install(&g_signal_kp, sym, hk_signal_pre);
	if (ret) {
		hk_log(HK_LOG_WARN, "signal probe refused %d\n", ret);
		return ret;
	}

	hk_signal_ensure_exit();
	g_signal_armed = true;
	return 0;
}

int hk_signal_uninstall(void)
{
	int ret;

	if (!g_signal_armed)
		return 0;
	ret = hk_kprobe_remove(&g_signal_kp);
	if (!ret)
		g_signal_armed = false;
	return ret;
}

unsigned int hk_signal_pending(void)
{
	return g_signal_armed ? 1U : 0U;
}

void hk_signal_exit(void)
{
	struct hk_signal_rule *ent;
	struct hk_signal_rule *tmp;
	unsigned long flags;

	(void)hk_signal_uninstall();
	spin_lock_irqsave(&g_signal_lock, flags);
	list_for_each_entry_safe(ent, tmp, &g_signal_rules, list) {
		list_del(&ent->list);
		ent->active = false;
	}
	spin_unlock_irqrestore(&g_signal_lock, flags);
}
