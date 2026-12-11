// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>

#include "hk.h"
#include "hk_kprobe.h"

typedef int (*register_kprobe_fn)(struct kprobe *p);
typedef void (*unregister_kprobe_fn)(struct kprobe *p);
typedef bool (*within_blacklist_fn)(unsigned long addr);
typedef int (*core_text_fn)(unsigned long addr);
typedef bool (*module_text_fn)(unsigned long addr);
#ifndef CONFIG_KPROBES_ON_FTRACE
typedef unsigned long (*ftrace_location_fn)(unsigned long ip);
#endif

static register_kprobe_fn g_register_kprobe;
static unregister_kprobe_fn g_unregister_kprobe;
static within_blacklist_fn g_within_blacklist;
static core_text_fn g_core_text;
static module_text_fn g_module_text;
#ifndef CONFIG_KPROBES_ON_FTRACE
static ftrace_location_fn g_ftrace_location;
#endif

/* one tracking node per live probe, the list has no ceiling */
struct hk_kprobe_node {
	struct list_head list;
	struct hk_kprobe *hook;
	bool installing;
	bool removing;
	unsigned int exit_gen;
};

static LIST_HEAD(g_kprobes);
static DEFINE_SPINLOCK(g_kprobe_lock);
static unsigned int g_kprobe_exit_gen;

struct hk_blacklist_saved {
	struct kprobe_blacklist_entry *entry;
	unsigned long start_addr;
	unsigned long end_addr;
};

static struct hk_blacklist_saved *g_blacklist_saved;
static size_t g_blacklist_count;
static bool g_blacklist_cleared;
static DEFINE_MUTEX(g_blacklist_lock);

static __nocfi noinline int call_register_kprobe(struct kprobe *p)
{
	register_kprobe_fn fn;

	fn = READ_ONCE(g_register_kprobe);
	if (!fn) {
		fn = (register_kprobe_fn)hk_resolve("register_kprobe");
		WRITE_ONCE(g_register_kprobe, fn);
	}
	if (!fn) {
		return -ENODATA;
	}
	return fn(p);
}

static __nocfi noinline int call_unregister_kprobe(struct kprobe *p)
{
	unregister_kprobe_fn fn;

	fn = READ_ONCE(g_unregister_kprobe);
	if (!fn) {
		fn = (unregister_kprobe_fn)hk_resolve("unregister_kprobe");
		WRITE_ONCE(g_unregister_kprobe, fn);
	}
	if (!fn) {
		return -ENODATA;
	}
	fn(p);
	return 0;
}

static __nocfi noinline bool call_within_blacklist(unsigned long addr)
{
	within_blacklist_fn fn;

	fn = READ_ONCE(g_within_blacklist);
	if (!fn) {
		fn = (within_blacklist_fn)hk_resolve("within_kprobe_blacklist");
		WRITE_ONCE(g_within_blacklist, fn);
	}
	return fn ? fn(addr) : false;
}

static __nocfi noinline bool call_core_text(unsigned long addr)
{
	core_text_fn fn;

	fn = READ_ONCE(g_core_text);
	if (!fn) {
		fn = (core_text_fn)hk_resolve("core_kernel_text");
		WRITE_ONCE(g_core_text, fn);
	}
	if (!fn) {
		return hk_addr_valid(addr);
	}
	return fn(addr);
}

static __nocfi noinline bool call_module_text(unsigned long addr)
{
	module_text_fn fn;

	fn = READ_ONCE(g_module_text);
	if (!fn) {
		fn = (module_text_fn)hk_resolve("is_module_text_address");
		WRITE_ONCE(g_module_text, fn);
	}
	return fn ? fn(addr) : false;
}

#ifndef CONFIG_KPROBES_ON_FTRACE
static __nocfi noinline unsigned long call_ftrace_location(unsigned long addr)
{
	ftrace_location_fn fn;

	fn = READ_ONCE(g_ftrace_location);
	if (!fn) {
		fn = (ftrace_location_fn)hk_resolve("ftrace_location");
		WRITE_ONCE(g_ftrace_location, fn);
	}
	return fn ? fn(addr) : 0;
}
#endif

void hk_kprobe_probe_gates(unsigned long addr, const char *sym,
			   u32 *gates_out, enum hk_kprobe_state *state_out,
			   const char **reason_out)
{
	u32 gates = 0;
	enum hk_kprobe_state st = HK_KPROBE_OK;
	const char *rsn = "no address gate matched";

	if (!hk_addr_valid(addr)) {
		gates |= HK_KP_F_NOT_KERNEL;
	} else {
		if (addr & 3)
			gates |= HK_KP_F_UNALIGNED;
		if (call_core_text(addr))
			gates |= HK_KP_F_KERNEL_TEXT;
		if (call_module_text(addr))
			gates |= HK_KP_F_MODULE_TEXT;
		if (call_within_blacklist(addr))
			gates |= HK_KP_F_BLACKLISTED;
#ifndef CONFIG_KPROBES_ON_FTRACE
		if (call_ftrace_location(addr) == addr)
			gates |= HK_KP_F_FTRACE;
#endif
	}
	if (sym && (str_has_prefix(sym, "__cfi_") ||
		    str_has_prefix(sym, "__pfx_")))
		gates |= HK_KP_F_CFI_PREFIX;

	if (gates & HK_KP_F_CFI_PREFIX) {
		st = HK_KPROBE_UNSUPPORTED;
		rsn = "cfi preamble symbol";
	} else if (gates & HK_KP_F_NOT_KERNEL) {
		st = HK_KPROBE_UNSUPPORTED;
		rsn = "not a kernel address";
	} else if (gates & HK_KP_F_UNALIGNED) {
		st = HK_KPROBE_UNSUPPORTED;
		rsn = "unaligned address";
	} else if (!(gates & (HK_KP_F_KERNEL_TEXT | HK_KP_F_MODULE_TEXT))) {
		st = HK_KPROBE_UNSUPPORTED;
		rsn = "not kernel text";
	} else if (gates & HK_KP_F_BLACKLISTED) {
		st = HK_KPROBE_BLACKLISTED;
		rsn = "kprobe blacklist, clear with hk_kprobe_clear_blacklist";
	} else if (gates & HK_KP_F_FTRACE) {
		st = HK_KPROBE_PATCHSITE;
		rsn = "ftrace call site";
	}

	if (gates_out)
		*gates_out = gates;
	if (state_out)
		*state_out = st;
	if (reason_out)
		*reason_out = rsn;
}

static __nocfi noinline enum hk_kprobe_state
hk_kprobe_gate_addr(unsigned long a, const char **reason)
{
	enum hk_kprobe_state st;

	hk_kprobe_probe_gates(a, NULL, NULL, &st, reason);
	return st;
}

static __nocfi noinline enum hk_kprobe_state
hk_kprobe_gate(const char *sym, unsigned long *addr, const char **reason)
{
	enum hk_kprobe_state st;
	unsigned long a;

	a = *sym ? hk_resolve(sym) : 0;
	if (!a) {
		*addr = 0;
		*reason = "symbol not resolved";
		return HK_KPROBE_UNRESOLVED;
	}
	*addr = a;
	hk_kprobe_probe_gates(a, sym, NULL, &st, reason);
	return st;
}

#ifndef HK_NO_COMPAT
int hk_kprobe_check(const char *sym, struct hk_kprobe_report *out)
{
	if (!sym || !out)
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	out->state = hk_kprobe_gate(sym, &out->addr, &out->reason);
	return 0;
}

int hk_kprobe_check_at(unsigned long addr, struct hk_kprobe_report *out)
{
	if (!addr || !out)
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	out->addr = addr;
	out->state = hk_kprobe_gate_addr(addr, &out->reason);
	return 0;
}
#endif

static void hk_kprobe_label(const struct hk_kprobe *h, char *buf, size_t len)
{
	if (h->kp.symbol_name)
		strscpy(buf, h->kp.symbol_name, len);
	else
		snprintf(buf, len, "0x%lx", (unsigned long)h->kp.addr);
}

static void hk_kprobe_fail(const char *label, int ret,
			   const struct hk_kprobe_report *rep)
{
	hk_log(HK_LOG_WARN, "kprobe %s failed %d %s\n", label, ret,
	       rep->reason);
}

static void hk_kprobe_fail_route(const struct hk_kprobe *h, int ret)
{
	struct hk_kprobe_report rep;
	char label[HK_PROBE_LABEL_LEN];

	hk_kprobe_label(h, label, sizeof(label));
	memset(&rep, 0, sizeof(rep));
	if (h->kp.symbol_name) {
		rep.state = hk_kprobe_gate(h->kp.symbol_name, &rep.addr,
					   &rep.reason);
		hk_kprobe_fail(label, ret, &rep);
		return;
	}
	rep.addr = (unsigned long)h->kp.addr;
	rep.state = hk_kprobe_gate_addr(rep.addr, &rep.reason);
	hk_kprobe_fail(label, ret, &rep);
}

static int hk_kprobe_drop(struct hk_kprobe *h)
{
	char label[HK_PROBE_LABEL_LEN];

	if (!call_unregister_kprobe(&h->kp)) {
		return 0;
	}

	hk_kprobe_label(h, label, sizeof(label));
	hk_log(HK_LOG_WARN,
	       "kprobe %s left registered, unregister_kprobe unresolved\n",
	       label);
	return -ENODATA;
}

static __nocfi noinline int
hk_kprobe_adjust_route(struct hk_kprobe *h, const char *sym,
		       unsigned long *requested)
{
	unsigned long addr;
	unsigned long out;
	int ret;

	if (!h->adjust)
		return 0;

	addr = sym ? hk_resolve(sym) : *requested;
	if (!addr)
		return -ENOENT;

	out = addr;
	ret = h->adjust(addr, h->arg, &out);
	if (ret)
		return ret;
	if (!hk_insn_addr_ok(out))
		return -EINVAL;

	*requested = addr;
	h->kp.symbol_name = NULL;
	h->kp.addr = (kprobe_opcode_t *)out;
	return 0;
}

static int hk_kprobe_install_one(struct hk_kprobe *h, const char *sym,
				 unsigned long addr, kprobe_pre_handler_t pre)
{
	struct hk_kprobe_node *node;
	struct hk_kprobe_node *ent;
	unsigned long requested = addr;
	unsigned long flags;
	char label[HK_PROBE_LABEL_LEN];
	bool busy;
	int ret;

	node = kzalloc(sizeof(*node), GFP_KERNEL);
	if (!node) {
		if (sym) {
			strscpy(label, sym, sizeof(label));
		} else {
			snprintf(label, sizeof(label), "0x%lx", addr);
		}
		hk_log(HK_LOG_WARN,
		       "kprobe %s failed -ENOMEM, no tracking node\n", label);
		return -ENOMEM;
	}

	spin_lock_irqsave(&g_kprobe_lock, flags);
	list_for_each_entry(ent, &g_kprobes, list) {
		if (ent->hook != h) {
			continue;
		}
		busy = ent->installing || ent->removing;
		spin_unlock_irqrestore(&g_kprobe_lock, flags);
		kfree(node);
		return busy ? -EBUSY : -EALREADY;
	}
	node->hook = h;
	node->installing = true;
	list_add(&node->list, &g_kprobes);
	spin_unlock_irqrestore(&g_kprobe_lock, flags);

	memset(&h->kp, 0, sizeof(h->kp));
	h->orig = 0;
	h->kp.symbol_name = sym;
	h->kp.addr = (kprobe_opcode_t *)addr;
	h->kp.pre_handler = pre;

	ret = hk_kprobe_adjust_route(h, sym, &requested);
	if (ret) {
		goto err;
	}
	ret = call_register_kprobe(&h->kp);
	if (ret) {
		hk_kprobe_fail_route(h, ret);
		goto err;
	}
	h->orig = requested ? requested : (unsigned long)h->kp.addr;
	spin_lock_irqsave(&g_kprobe_lock, flags);
	node->installing = false;
	spin_unlock_irqrestore(&g_kprobe_lock, flags);

	hk_kprobe_label(h, label, sizeof(label));
	hk_log(HK_LOG_INFO, "kprobe %s @ 0x%lx\n", label, h->orig);
	return 0;

err:
	spin_lock_irqsave(&g_kprobe_lock, flags);
	list_del(&node->list);
	spin_unlock_irqrestore(&g_kprobe_lock, flags);
	kfree(node);
	return ret;
}

int hk_kprobe_install(struct hk_kprobe *h, const char *sym,
		      kprobe_pre_handler_t pre)
{
	if (!h || !sym || !pre) {
		return -EINVAL;
	}
	return hk_kprobe_install_one(h, sym, 0, pre);
}

int hk_kprobe_install_at(struct hk_kprobe *h, unsigned long addr,
			 kprobe_pre_handler_t pre)
{
	if (!h || !addr || !pre || !hk_insn_addr_ok(addr)) {
		return -EINVAL;
	}
	return hk_kprobe_install_one(h, NULL, addr, pre);
}

int hk_kprobe_remove(struct hk_kprobe *h)
{
	struct hk_kprobe_node *node;
	struct hk_kprobe_node *found = NULL;
	unsigned long flags;
	int ret;

	if (!h)
		return -EINVAL;

	spin_lock_irqsave(&g_kprobe_lock, flags);
	list_for_each_entry(node, &g_kprobes, list) {
		if (node->hook != h)
			continue;
		if (node->installing || node->removing) {
			spin_unlock_irqrestore(&g_kprobe_lock, flags);
			return -EBUSY;
		}
		node->removing = true;
		found = node;
		break;
	}
	spin_unlock_irqrestore(&g_kprobe_lock, flags);

	/* not tracked means not registered, a second remove is a no op */
	if (!found)
		return 0;

	/* unregister sleeps, keep the reservation while outside the list lock */
	ret = hk_kprobe_drop(h);
	spin_lock_irqsave(&g_kprobe_lock, flags);
	if (ret) {
		found->removing = false;
		spin_unlock_irqrestore(&g_kprobe_lock, flags);
		return ret;
	}
	list_del(&found->list);
	spin_unlock_irqrestore(&g_kprobe_lock, flags);
	kfree(found);
	return 0;
}

int hk_kprobe_clear_blacklist(void)
{
	struct kprobe_blacklist_entry *ent;
	struct list_head *head;
	size_t count = 0;
	size_t i = 0;

	mutex_lock(&g_blacklist_lock);
	if (g_blacklist_cleared) {
		mutex_unlock(&g_blacklist_lock);
		return 0;
	}

	head = (struct list_head *)hk_resolve("kprobe_blacklist");
	if (!head || !hk_addr_valid((unsigned long)head)) {
		mutex_unlock(&g_blacklist_lock);
		return -ENOENT;
	}

	list_for_each_entry(ent, head, list) {
		if (ent->start_addr && ent->end_addr)
			count++;
	}

	if (count) {
		g_blacklist_saved = kcalloc(count, sizeof(*g_blacklist_saved),
					    GFP_KERNEL);
		if (!g_blacklist_saved) {
			mutex_unlock(&g_blacklist_lock);
			return -ENOMEM;
		}
	}

	list_for_each_entry(ent, head, list) {
		if (!ent->start_addr || !ent->end_addr)
			continue;
		if (i >= count) {
			break;
		}
		g_blacklist_saved[i].entry = ent;
		g_blacklist_saved[i].start_addr = ent->start_addr;
		g_blacklist_saved[i].end_addr = ent->end_addr;
		WRITE_ONCE(ent->start_addr, 0);
		WRITE_ONCE(ent->end_addr, 0);
		i++;
	}

	g_blacklist_count = i;
	g_blacklist_cleared = true;
	hk_log(HK_LOG_INFO, "kprobe blacklist cleared %zu entries\n", i);
	mutex_unlock(&g_blacklist_lock);
	return 0;
}

void hk_kprobe_restore_blacklist(void)
{
	struct hk_blacklist_saved *s;
	size_t i;

	mutex_lock(&g_blacklist_lock);
	if (!g_blacklist_cleared) {
		mutex_unlock(&g_blacklist_lock);
		return;
	}

	for (i = 0; i < g_blacklist_count; i++) {
		s = &g_blacklist_saved[i];

		if (!s->entry)
			continue;
		WRITE_ONCE(s->entry->start_addr, s->start_addr);
		WRITE_ONCE(s->entry->end_addr, s->end_addr);
	}

	kfree(g_blacklist_saved);
	g_blacklist_saved = NULL;
	g_blacklist_count = 0;
	g_blacklist_cleared = false;
	hk_log(HK_LOG_INFO, "kprobe blacklist restored\n");
	mutex_unlock(&g_blacklist_lock);
}

void hk_kprobe_exit(void)
{
	struct hk_kprobe_node *node;
	struct hk_kprobe_node *found;
	unsigned long flags;
	unsigned int gen;
	int ret;

	spin_lock_irqsave(&g_kprobe_lock, flags);
	if (!++g_kprobe_exit_gen) {
		g_kprobe_exit_gen = 1;
	}
	gen = g_kprobe_exit_gen;
	spin_unlock_irqrestore(&g_kprobe_lock, flags);

	for (;;) {
		found = NULL;
		spin_lock_irqsave(&g_kprobe_lock, flags);
		list_for_each_entry(node, &g_kprobes, list) {
			if (node->installing || node->removing ||
			    node->exit_gen == gen) {
				continue;
			}
			node->removing = true;
			node->exit_gen = gen;
			found = node;
			break;
		}
		spin_unlock_irqrestore(&g_kprobe_lock, flags);
		if (!found) {
			break;
		}

		ret = hk_kprobe_drop(found->hook);
		spin_lock_irqsave(&g_kprobe_lock, flags);
		if (ret) {
			found->removing = false;
		} else {
			list_del(&found->list);
		}
		spin_unlock_irqrestore(&g_kprobe_lock, flags);
		if (!ret) {
			kfree(found);
		}
	}

	hk_kprobe_restore_blacklist();
}

unsigned int hk_kprobe_pending(void)
{
	unsigned int count = 0;
	struct hk_kprobe_node *node;
	unsigned long flags;

	spin_lock_irqsave(&g_kprobe_lock, flags);
	list_for_each_entry(node, &g_kprobes, list)
		count++;
	spin_unlock_irqrestore(&g_kprobe_lock, flags);
	return count;
}
