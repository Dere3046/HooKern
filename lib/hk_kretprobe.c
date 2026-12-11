// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>

#include "hk.h"
#include "hk_kprobe.h"
#include "hk_kretprobe.h"

#define HK_KRETPROBE_MIN_MAXACTIVE	64
#define HK_KRETPROBE_CPU_MULT		16

typedef int (*register_kretprobe_fn)(struct kretprobe *rp);
typedef void (*unregister_kretprobe_fn)(struct kretprobe *rp);

static register_kretprobe_fn g_register_kretprobe;
static unregister_kretprobe_fn g_unregister_kretprobe;

/* one tracking node per live probe, the list has no ceiling */
struct hk_kretprobe_node {
	struct list_head list;
	struct hk_kretprobe *hook;
	bool installing;
	bool removing;
	unsigned int exit_gen;
};

static LIST_HEAD(g_kretprobes);
static DEFINE_SPINLOCK(g_kretprobe_lock);
static unsigned int g_kretprobe_exit_gen;

static __nocfi noinline int call_register_kretprobe(struct kretprobe *rp)
{
	register_kretprobe_fn fn;

	fn = READ_ONCE(g_register_kretprobe);
	if (!fn) {
		fn = (register_kretprobe_fn)hk_resolve("register_kretprobe");
		WRITE_ONCE(g_register_kretprobe, fn);
	}
	if (!fn) {
		return -ENODATA;
	}
	return fn(rp);
}

static __nocfi noinline int call_unregister_kretprobe(struct kretprobe *rp)
{
	unregister_kretprobe_fn fn;

	fn = READ_ONCE(g_unregister_kretprobe);
	if (!fn) {
		fn = (unregister_kretprobe_fn)hk_resolve("unregister_kretprobe");
		WRITE_ONCE(g_unregister_kretprobe, fn);
	}
	if (!fn) {
		return -ENODATA;
	}
	fn(rp);
	return 0;
}

/* an address and a symbol read the same in a log, one of them is just longer */
static void hk_kretprobe_label(const struct hk_kretprobe *h, char *buf, size_t len)
{
	if (h->rp.kp.symbol_name)
		strscpy(buf, h->rp.kp.symbol_name, len);
	else
		snprintf(buf, len, "0x%lx", (unsigned long)h->rp.kp.addr);
}

static void hk_kretprobe_fail(const char *label, int ret,
			      const struct hk_kprobe_report *rep)
{
	hk_log(HK_LOG_WARN, "kretprobe %s failed %d %s\n", label, ret,
	       rep->reason);
}

static void hk_kretprobe_fail_route(const struct hk_kretprobe *h, int ret)
{
	struct hk_kprobe_report rep;
	char label[HK_PROBE_LABEL_LEN];

	hk_kretprobe_label(h, label, sizeof(label));
	memset(&rep, 0, sizeof(rep));
	if (h->rp.kp.symbol_name) {
		rep.addr = hk_resolve(h->rp.kp.symbol_name);
		if (!rep.addr) {
			rep.state = HK_KPROBE_UNRESOLVED;
			rep.reason = "symbol not resolved";
		} else {
			hk_kprobe_probe_gates(rep.addr, h->rp.kp.symbol_name,
					      NULL, &rep.state, &rep.reason);
		}
		hk_kretprobe_fail(label, ret, &rep);
		return;
	}
	rep.addr = (unsigned long)h->rp.kp.addr;
	hk_kprobe_probe_gates(rep.addr, NULL, NULL, &rep.state, &rep.reason);
	hk_kretprobe_fail(label, ret, &rep);
}

/* an unregistered probe on module text is a use after free, say so */
static int hk_kretprobe_drop(struct hk_kretprobe *h)
{
	char label[HK_PROBE_LABEL_LEN];

	if (!call_unregister_kretprobe(&h->rp)) {
		return 0;
	}

	hk_kretprobe_label(h, label, sizeof(label));
	hk_log(HK_LOG_WARN,
	       "kretprobe %s left registered, unregister unresolved\n", label);
	return -ENODATA;
}

static int hk_kretprobe_install_one(struct hk_kretprobe *h, const char *sym,
				    unsigned long addr,
				    kretprobe_handler_t entry,
				    kretprobe_handler_t handler,
				    size_t data_size)
{
	struct hk_kretprobe_node *node;
	struct hk_kretprobe_node *ent;
	unsigned long flags;
	char label[HK_PROBE_LABEL_LEN];
	bool busy;
	int maxactive;
	int ret;

	node = kzalloc(sizeof(*node), GFP_KERNEL);
	if (!node) {
		if (sym) {
			strscpy(label, sym, sizeof(label));
		} else {
			snprintf(label, sizeof(label), "0x%lx", addr);
		}
		hk_log(HK_LOG_WARN,
		       "kretprobe %s failed -ENOMEM, no tracking node\n",
		       label);
		return -ENOMEM;
	}

	spin_lock_irqsave(&g_kretprobe_lock, flags);
	list_for_each_entry(ent, &g_kretprobes, list) {
		if (ent->hook != h) {
			continue;
		}
		busy = ent->installing || ent->removing;
		spin_unlock_irqrestore(&g_kretprobe_lock, flags);
		kfree(node);
		return busy ? -EBUSY : -EALREADY;
	}
	node->hook = h;
	node->installing = true;
	list_add(&node->list, &g_kretprobes);
	spin_unlock_irqrestore(&g_kretprobe_lock, flags);

	maxactive = h->rp.maxactive;
	memset(&h->rp, 0, sizeof(h->rp));
	h->orig = 0;
	h->rp.kp.symbol_name = sym;
	h->rp.kp.addr = (kprobe_opcode_t *)addr;
	h->rp.entry_handler = entry;
	h->rp.handler = handler;
	h->rp.data_size = data_size;
	h->rp.maxactive = maxactive;
	if (h->rp.maxactive <= 0) {
		h->rp.maxactive = max_t(unsigned int,
					HK_KRETPROBE_MIN_MAXACTIVE,
					num_possible_cpus() *
					HK_KRETPROBE_CPU_MULT);
	}

	ret = call_register_kretprobe(&h->rp);
	if (ret) {
		hk_kretprobe_fail_route(h, ret);
		spin_lock_irqsave(&g_kretprobe_lock, flags);
		list_del(&node->list);
		spin_unlock_irqrestore(&g_kretprobe_lock, flags);
		kfree(node);
		return ret;
	}
	h->orig = addr ? addr : (unsigned long)h->rp.kp.addr;
	spin_lock_irqsave(&g_kretprobe_lock, flags);
	node->installing = false;
	spin_unlock_irqrestore(&g_kretprobe_lock, flags);

	hk_kretprobe_label(h, label, sizeof(label));
	hk_log(HK_LOG_INFO, "kretprobe %s @ 0x%lx\n", label,
	       (unsigned long)h->rp.kp.addr);
	return 0;
}

int hk_kretprobe_install_ex(struct hk_kretprobe *h, const char *sym,
			    kretprobe_handler_t entry,
			    kretprobe_handler_t handler,
			    size_t data_size)
{
	if (!h || !sym || !handler) {
		return -EINVAL;
	}
	return hk_kretprobe_install_one(h, sym, 0, entry, handler, data_size);
}

int hk_kretprobe_install_ex_at(struct hk_kretprobe *h, unsigned long addr,
			       kretprobe_handler_t entry,
			       kretprobe_handler_t handler,
			       size_t data_size)
{
	if (!h || !addr || !handler || !hk_insn_addr_ok(addr)) {
		return -EINVAL;
	}
	return hk_kretprobe_install_one(h, NULL, addr, entry, handler,
				       data_size);
}

int hk_kretprobe_install(struct hk_kretprobe *h, const char *sym,
			 kretprobe_handler_t handler)
{
	return hk_kretprobe_install_ex(h, sym, NULL, handler, 0);
}

int hk_kretprobe_install_at(struct hk_kretprobe *h, unsigned long addr,
			    kretprobe_handler_t handler)
{
	return hk_kretprobe_install_ex_at(h, addr, NULL, handler, 0);
}

int hk_kretprobe_remove(struct hk_kretprobe *h)
{
	struct hk_kretprobe_node *node;
	struct hk_kretprobe_node *found = NULL;
	unsigned long flags;
	int ret;

	if (!h)
		return -EINVAL;

	spin_lock_irqsave(&g_kretprobe_lock, flags);
	list_for_each_entry(node, &g_kretprobes, list) {
		if (node->hook != h)
			continue;
		if (node->installing || node->removing) {
			spin_unlock_irqrestore(&g_kretprobe_lock, flags);
			return -EBUSY;
		}
		node->removing = true;
		found = node;
		break;
	}
	spin_unlock_irqrestore(&g_kretprobe_lock, flags);

	/* not tracked means not registered, a second remove is a no op */
	if (!found)
		return 0;

	/* unregister sleeps, keep the reservation while outside the list lock */
	ret = hk_kretprobe_drop(h);
	spin_lock_irqsave(&g_kretprobe_lock, flags);
	if (ret) {
		found->removing = false;
		spin_unlock_irqrestore(&g_kretprobe_lock, flags);
		return ret;
	}
	list_del(&found->list);
	spin_unlock_irqrestore(&g_kretprobe_lock, flags);
	kfree(found);
	return 0;
}

void hk_kretprobe_exit(void)
{
	struct hk_kretprobe_node *node;
	struct hk_kretprobe_node *found;
	unsigned long flags;
	unsigned int gen;
	int ret;

	spin_lock_irqsave(&g_kretprobe_lock, flags);
	if (!++g_kretprobe_exit_gen) {
		g_kretprobe_exit_gen = 1;
	}
	gen = g_kretprobe_exit_gen;
	spin_unlock_irqrestore(&g_kretprobe_lock, flags);

	for (;;) {
		found = NULL;
		spin_lock_irqsave(&g_kretprobe_lock, flags);
		list_for_each_entry(node, &g_kretprobes, list) {
			if (node->installing || node->removing ||
			    node->exit_gen == gen) {
				continue;
			}
			node->removing = true;
			node->exit_gen = gen;
			found = node;
			break;
		}
		spin_unlock_irqrestore(&g_kretprobe_lock, flags);
		if (!found) {
			break;
		}

		ret = hk_kretprobe_drop(found->hook);
		spin_lock_irqsave(&g_kretprobe_lock, flags);
		if (ret) {
			found->removing = false;
		} else {
			list_del(&found->list);
		}
		spin_unlock_irqrestore(&g_kretprobe_lock, flags);
		if (!ret) {
			kfree(found);
		}
	}
}

unsigned int hk_kretprobe_pending(void)
{
	unsigned int count = 0;
	struct hk_kretprobe_node *node;
	unsigned long flags;

	spin_lock_irqsave(&g_kretprobe_lock, flags);
	list_for_each_entry(node, &g_kretprobes, list)
		count++;
	spin_unlock_irqrestore(&g_kretprobe_lock, flags);
	return count;
}
