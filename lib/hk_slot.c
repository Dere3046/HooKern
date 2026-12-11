// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "hk.h"
#include "hk_patch.h"
#include "hk_slot.h"

struct hk_slot_entry {
	struct list_head list;
	void **slot;
	void *orig;
	bool unhooking;
	bool installing;
	unsigned int exit_gen;
	bool has_writer;
	struct hk_write writer;
};

static LIST_HEAD(g_slots);
static LIST_HEAD(g_slot_broken);
static DEFINE_SPINLOCK(g_slot_lock);
static unsigned int g_slot_exit_gen;
static bool g_slot_exit_reg;

static struct hk_exit_ops g_slot_exit_ops = {
	.exit = hk_slot_exit,
	.pending = hk_slot_pending,
};

static void hk_slot_ensure_exit(void)
{
	if (g_slot_exit_reg)
		return;
	g_slot_exit_reg = true;
	hk_exit_register(&g_slot_exit_ops);
}

unsigned int hk_slot_pending(void)
{
	unsigned int count = 0;
	struct hk_slot_entry *ent;
	unsigned long flags;

	spin_lock_irqsave(&g_slot_lock, flags);
	list_for_each_entry(ent, &g_slots, list)
		count++;
	list_for_each_entry(ent, &g_slot_broken, list)
		count++;
	spin_unlock_irqrestore(&g_slot_lock, flags);
	return count;
}

int hk_slot_hook(void **slot, void *repl, void **orig_out,
		 const struct hk_write *w)
{
	struct hk_slot_entry *ent;
	struct hk_slot_entry *new;
	unsigned long flags;
	void *orig;
	void *prev_out = NULL;
	int ret;

	if (!slot || !hk_slot_addr_ok(slot) || !repl)
		return -EINVAL;

	new = kzalloc(sizeof(*new), GFP_KERNEL);
	if (!new)
		return -ENOMEM;

	hk_slot_ensure_exit();

	spin_lock_irqsave(&g_slot_lock, flags);
	list_for_each_entry(ent, &g_slots, list) {
		bool busy = ent->unhooking || ent->installing;

		if (ent->slot != slot) {
			continue;
		}
		spin_unlock_irqrestore(&g_slot_lock, flags);
		kfree(new);
		return busy ? -EBUSY : -EEXIST;
	}
	list_for_each_entry(ent, &g_slot_broken, list) {
		if (ent->slot != slot)
			continue;
		spin_unlock_irqrestore(&g_slot_lock, flags);
		kfree(new);
		return -EEXIST;
	}
	if (copy_from_kernel_nofault(&orig, slot, sizeof(orig))) {
		spin_unlock_irqrestore(&g_slot_lock, flags);
		kfree(new);
		return -EFAULT;
	}
	new->slot = slot;
	new->orig = orig;
	new->unhooking = false;
	new->installing = true;
	if (w) {
		new->has_writer = true;
		new->writer = *w;
	}
	/* reserve slot under lock then release before sleeping fixmap write */
	list_add(&new->list, &g_slots);
	spin_unlock_irqrestore(&g_slot_lock, flags);

	if (orig_out) {
		prev_out = READ_ONCE(*orig_out);
		WRITE_ONCE(*orig_out, orig);
		smp_wmb();
	}

	ret = hk_patch_write_by(slot, (unsigned long)repl, w);
	if (!ret) {
		void *now;

		/* verify stored pointer since stage2 protection may silently drop stores */
		if (copy_from_kernel_nofault(&now, slot, sizeof(now)) ||
		    now != repl)
			ret = -EIO;
	}
	if (ret) {
		if (orig_out) {
			WRITE_ONCE(*orig_out, prev_out);
			smp_wmb();
		}
		spin_lock_irqsave(&g_slot_lock, flags);
		list_del(&new->list);
		spin_unlock_irqrestore(&g_slot_lock, flags);
		kfree(new);
		return ret;
	}

	spin_lock_irqsave(&g_slot_lock, flags);
	new->installing = false;
	spin_unlock_irqrestore(&g_slot_lock, flags);

	hk_log(HK_LOG_INFO, "slot hook %px -> %ps\n", slot, repl);
	return 0;
}

int hk_slot_remove(void **slot, const struct hk_write *w)
{
	struct hk_slot_entry *ent;
	struct hk_slot_entry *found = NULL;
	const struct hk_write *writer = w;
	unsigned long flags;
	bool from_broken = false;
	void *now;
	int ret;

	if (!slot || !hk_slot_addr_ok(slot))
		return -EINVAL;

	spin_lock_irqsave(&g_slot_lock, flags);
	list_for_each_entry(ent, &g_slots, list) {
		if (ent->slot != slot)
			continue;
		if (ent->unhooking || ent->installing) {
			spin_unlock_irqrestore(&g_slot_lock, flags);
			return -EBUSY;
		}
		ent->unhooking = true;
		found = ent;
		break;
	}
	if (!found) {
		list_for_each_entry(ent, &g_slot_broken, list) {
			if (ent->slot != slot)
				continue;
			if (ent->unhooking || ent->installing) {
				spin_unlock_irqrestore(&g_slot_lock, flags);
				return -EBUSY;
			}
			ent->unhooking = true;
			found = ent;
			from_broken = true;
			break;
		}
	}
	spin_unlock_irqrestore(&g_slot_lock, flags);

	if (!found)
		return -ENOENT;

	if (!writer && found->has_writer)
		writer = &found->writer;

	ret = hk_patch_write_by(slot, (unsigned long)found->orig, writer);
	if (!ret) {
		if (copy_from_kernel_nofault(&now, slot, sizeof(now)) ||
		    now != found->orig)
			ret = -EIO;
	}

	spin_lock_irqsave(&g_slot_lock, flags);
	list_del(&found->list);
	found->unhooking = false;
	if (ret) {
		hk_log(HK_LOG_WARN, "slot remove %px failed %d\n", slot, ret);
		/* track failed restores so exit retries and blocks unload */
		list_add(&found->list, &g_slot_broken);
		spin_unlock_irqrestore(&g_slot_lock, flags);
		return ret;
	}
	spin_unlock_irqrestore(&g_slot_lock, flags);
	if (from_broken)
		hk_log(HK_LOG_INFO, "slot retry restore %px ok\n", slot);
	kfree(found);
	return 0;
}

int hk_slot_hook_batch(struct hk_slot_item *items, size_t count, u32 flags,
		       const struct hk_write *w)
{
	size_t i;
	int first_err = 0;

	if (!items)
		return -EINVAL;

	for (i = 0; i < count; i++) {
		items[i].err = hk_slot_hook(items[i].slot, items[i].repl,
					    items[i].orig_out, w);
		if (items[i].err) {
			if (!first_err)
				first_err = items[i].err;
			if (flags & HK_SLOT_F_ATOMIC_ROLLBACK) {
				while (i > 0) {
					i--;
					(void)hk_slot_remove(items[i].slot, w);
				}
				return first_err;
			}
		}
	}
	return first_err;
}

int hk_slot_remove_batch(struct hk_slot_item *items, size_t count,
			 const struct hk_write *w)
{
	size_t i;
	int first_err = 0;

	if (!items)
		return -EINVAL;

	for (i = 0; i < count; i++) {
		items[i].err = hk_slot_remove(items[i].slot, w);
		if (items[i].err && !first_err)
			first_err = items[i].err;
	}
	return first_err;
}

void hk_slot_exit(void)
{
	struct hk_slot_entry *ent;
	struct hk_slot_entry *found;
	const struct hk_write *writer;
	unsigned long flags;
	unsigned int gen;
	bool from_broken;
	void *now;
	int ret;

	spin_lock_irqsave(&g_slot_lock, flags);
	if (!++g_slot_exit_gen) {
		g_slot_exit_gen = 1;
	}
	gen = g_slot_exit_gen;
	spin_unlock_irqrestore(&g_slot_lock, flags);

	for (;;) {
		found = NULL;
		from_broken = false;
		spin_lock_irqsave(&g_slot_lock, flags);
		list_for_each_entry(ent, &g_slots, list) {
			if (ent->installing || ent->unhooking ||
			    ent->exit_gen == gen) {
				continue;
			}
			found = ent;
			break;
		}
		if (!found) {
			list_for_each_entry(ent, &g_slot_broken, list) {
				if (ent->installing || ent->unhooking ||
				    ent->exit_gen == gen) {
					continue;
				}
				found = ent;
				from_broken = true;
				break;
			}
		}
		if (found) {
			found->unhooking = true;
			found->exit_gen = gen;
		}
		spin_unlock_irqrestore(&g_slot_lock, flags);
		if (!found) {
			break;
		}

		writer = found->has_writer ? &found->writer : NULL;
		ret = hk_patch_write_by(found->slot, (unsigned long)found->orig,
					writer);
		if (!ret && (copy_from_kernel_nofault(&now, found->slot,
						      sizeof(now)) ||
			     now != found->orig)) {
			ret = -EIO;
		}
		if (ret) {
			hk_log(HK_LOG_WARN, "slot restore %p failed %d\n",
			       found->slot, ret);
		}

		spin_lock_irqsave(&g_slot_lock, flags);
		if (ret) {
			found->unhooking = false;
			if (!from_broken) {
				list_move(&found->list, &g_slot_broken);
			}
		} else {
			list_del(&found->list);
		}
		spin_unlock_irqrestore(&g_slot_lock, flags);
		if (!ret) {
			kfree(found);
		}
	}
}
