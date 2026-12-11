// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>

#include "hk.h"
#include "hk_sighook.h"
#include "hk_signal.h"

#ifndef HK_NO_COMPAT
struct hk_sighook_compat_node {
	struct list_head list;
	struct rcu_head rcu;
	struct hk_signal_rule rule;
	hk_sighook_fn fn;
	void *priv;
};

static LIST_HEAD(g_sighook_compat);
static DEFINE_SPINLOCK(g_sighook_compat_lock);

static void hk_sighook_tramp(const struct hk_signal_ctx *ctx)
{
	struct hk_sighook_compat_node *n = ctx->priv;
	struct hk_sighook_context compat;

	compat.signal = ctx->signal;
	compat.pc = ctx->pc;
	compat.regs = ctx->regs;
	compat.priv = n->priv;
	n->fn(&compat);
}

int hk_sighook_add(unsigned long start, unsigned long end, hk_sighook_fn fn,
		   void *priv)
{
	struct hk_sighook_compat_node *node;
	struct hk_signal_rule_cfg cfg;
	unsigned long flags;
	int ret;

	if (!fn)
		return -EINVAL;

	node = kzalloc(sizeof(*node), GFP_KERNEL);
	if (!node)
		return -ENOMEM;

	node->fn = fn;
	node->priv = priv;

	memset(&cfg, 0, sizeof(cfg));
	cfg.size = sizeof(cfg);
	cfg.start = start;
	cfg.end = end;
	cfg.fn = hk_sighook_tramp;
	cfg.priv = node;
	ret = hk_signal_add(&node->rule, &cfg);
	if (ret) {
		kfree(node);
		return ret;
	}

	spin_lock_irqsave(&g_sighook_compat_lock, flags);
	list_add(&node->list, &g_sighook_compat);
	spin_unlock_irqrestore(&g_sighook_compat_lock, flags);
	return 0;
}

void hk_sighook_del(hk_sighook_fn fn)
{
	struct hk_sighook_compat_node *node;
	struct hk_sighook_compat_node *tmp;
	LIST_HEAD(drop);
	unsigned long flags;

	if (!fn)
		return;

	spin_lock_irqsave(&g_sighook_compat_lock, flags);
	list_for_each_entry_safe(node, tmp, &g_sighook_compat, list) {
		if (node->fn != fn)
			continue;
		list_move(&node->list, &drop);
	}
	spin_unlock_irqrestore(&g_sighook_compat_lock, flags);

	list_for_each_entry_safe(node, tmp, &drop, list) {
		(void)hk_signal_remove(&node->rule);
		list_del(&node->list);
		kfree_rcu(node, rcu);
	}
}

int hk_sighook_probe(char *out, size_t len)
{
	struct hk_signal_info info;
	int ret;

	if (!out || !len)
		return -EINVAL;
	out[0] = 0;

	memset(&info, 0, sizeof(info));
	info.size = sizeof(info);
	ret = hk_signal_inspect("setup_rt_frame", 0, &info);
	if (ret)
		return ret;
	if (!info.resolved)
		return -ENOENT;
	if (!info.readable) {
		scnprintf(out, len, "setup_rt_frame unreadable");
		return 0;
	}
	scnprintf(out, len, "setup_rt_frame 0x%lx entry %08x %08x",
		  info.addr, info.insns[0], info.insns[1]);
	return 0;
}

int hk_sighook_install(void)
{
	return hk_signal_install(NULL);
}
#endif

unsigned int hk_sighook_pending(void)
{
	return hk_signal_pending();
}

void hk_sighook_exit(void)
{
#ifndef HK_NO_COMPAT
	struct hk_sighook_compat_node *node;
	struct hk_sighook_compat_node *tmp;
	LIST_HEAD(drop);
	unsigned long flags;

	hk_signal_exit();
	spin_lock_irqsave(&g_sighook_compat_lock, flags);
	list_splice_init(&g_sighook_compat, &drop);
	spin_unlock_irqrestore(&g_sighook_compat_lock, flags);

	synchronize_rcu();
	list_for_each_entry_safe(node, tmp, &drop, list) {
		list_del(&node->list);
		kfree(node);
	}
	rcu_barrier();
#else
	hk_signal_exit();
#endif
}
