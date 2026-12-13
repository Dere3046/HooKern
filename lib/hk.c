// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/vmalloc.h>

#include "hk.h"
#include "hk_ptr.h"
#include "hk_kprobe.h"
#include "hk_kretprobe.h"
#include "hk_redir.h"
#include "hk_sighook.h"
#include "hk_inline.h"
#include "hk_patch.h"

static struct hk_env g_cfg;
/* keep injected callbacks alive during teardown retries while blocking reinit */
static bool g_exiting;
static bool g_teardown;
static LIST_HEAD(g_exit_ops);
static DEFINE_SPINLOCK(g_exit_lock);

typedef void *(*hk_vmalloc_node_range_fn)(unsigned long size,
					  unsigned long align,
					  unsigned long start,
					  unsigned long end,
					  gfp_t gfp_mask,
					  pgprot_t prot,
					  unsigned long vm_flags,
					  int node,
					  const void *caller);

typedef void (*hk_synchronize_rcu_tasks_fn)(void);

static hk_vmalloc_node_range_fn g_vmalloc_node_range;
static hk_synchronize_rcu_tasks_fn g_synchronize_rcu_tasks;

__nocfi noinline unsigned long hk_resolve(const char *name)
{
	unsigned long addr;

	if (!name || !g_cfg.resolve ||
	    (READ_ONCE(g_exiting) && !READ_ONCE(g_teardown))) {
		return 0;
	}
	addr = g_cfg.resolve(name);
	return addr && hk_addr_valid(addr) ? addr : 0;
}

__nocfi noinline unsigned long hk_resolve_next(unsigned long addr)
{
	unsigned long next;

	if (!addr) {
		return 0;
	}
	if (g_cfg.resolve_next &&
	    (!READ_ONCE(g_exiting) || READ_ONCE(g_teardown))) {
		next = g_cfg.resolve_next(addr);
		if (next && hk_addr_valid(next) && next > addr) {
			return next;
		}
	}
	return 0;
}

__nocfi noinline bool hk_addr_valid(unsigned long v)
{
	if (g_cfg.addr_valid &&
	    (!READ_ONCE(g_exiting) || READ_ONCE(g_teardown)))
		return g_cfg.addr_valid(v, g_cfg.addr_arg);
	return hk_ker_addr_ok(v);
}

int hk_struct_in(void *dst, size_t dst_sz, const void *src, u32 src_sz,
		 u32 min_sz)
{
	size_t n;

	if (!dst || !src || dst_sz < sizeof(u32))
		return -EINVAL;
	if (src_sz && src_sz < min_sz)
		return -EINVAL;

	n = src_sz ? min_t(size_t, src_sz, dst_sz) : dst_sz;
	memset(dst, 0, dst_sz);
	memcpy(dst, src, n);
	*(u32 *)dst = (u32)dst_sz;
	return 0;
}

__nocfi noinline void hk_log(enum hk_log_level level, const char *fmt, ...)
{
	char buf[256];
	va_list ap;

	if (!fmt)
		return;
	va_start(ap, fmt);
	vscnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);

	if (g_cfg.log && !READ_ONCE(g_exiting)) {
		g_cfg.log(level, buf, g_cfg.log_arg);
		return;
	}
	switch (level) {
	case HK_LOG_ERR:
		pr_err("[lkmhook] %s", buf);
		break;
	case HK_LOG_WARN:
		pr_warn("[lkmhook] %s", buf);
		break;
	default:
		pr_info("[lkmhook] %s", buf);
		break;
	}
}

__nocfi noinline void *hk_exec_alloc_near(size_t size, unsigned long target)
{
	hk_vmalloc_node_range_fn fn;
	unsigned long vm_lo = VMALLOC_START;
	unsigned long lo;
	unsigned long hi;
	void *mem;

	if (!size)
		return NULL;
	if (g_cfg.alloc_exec && !READ_ONCE(g_exiting))
		return g_cfg.alloc_exec(size, g_cfg.alloc_arg);

	fn = READ_ONCE(g_vmalloc_node_range);
	if (!fn) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
		fn = (hk_vmalloc_node_range_fn)
			hk_resolve("__vmalloc_node_range_noprof");
#endif
		if (!fn) {
			fn = (hk_vmalloc_node_range_fn)
				hk_resolve("__vmalloc_node_range");
		}
		if (!fn) {
			return NULL;
		}
		WRITE_ONCE(g_vmalloc_node_range, fn);
	}

	if (target) {
		size_t aligned_size = PAGE_ALIGN(size);

#ifdef MODULES_VADDR
		vm_lo = min_t(unsigned long, MODULES_VADDR, VMALLOC_START);
#endif
		lo = target > HK_NEAR_ALLOC_RANGE ?
			target - HK_NEAR_ALLOC_RANGE : 0;
		hi = target > ULONG_MAX - HK_NEAR_ALLOC_RANGE ?
			ULONG_MAX : target + HK_NEAR_ALLOC_RANGE;
		lo = max(lo, vm_lo);
		hi = min_t(unsigned long, hi, VMALLOC_END) & PAGE_MASK;
		if (lo <= hi && hi - lo >= PAGE_SIZE) {
			lo = PAGE_ALIGN(lo);
		} else {
			lo = hi;
		}
		if (aligned_size >= size && hi > lo &&
		    aligned_size <= hi - lo) {
			mem = fn(size, PAGE_SIZE, lo, hi,
				 GFP_KERNEL | __GFP_NOWARN, PAGE_KERNEL_EXEC,
				 VM_FLUSH_RESET_PERMS, NUMA_NO_NODE,
				 __builtin_return_address(0));
			if (mem) {
				return mem;
			}
		}
	}

	return fn(size, PAGE_SIZE, VMALLOC_START, VMALLOC_END,
		  GFP_KERNEL | __GFP_NOWARN, PAGE_KERNEL_EXEC,
		  VM_FLUSH_RESET_PERMS, NUMA_NO_NODE,
		  __builtin_return_address(0));
}

void *hk_exec_alloc(size_t size)
{
	return hk_exec_alloc_near(size, 0);
}

__nocfi noinline void hk_exec_free(void *mem, size_t size)
{
	if (!mem)
		return;
	if (g_cfg.free_exec) {
		g_cfg.free_exec(mem, size, g_cfg.alloc_arg);
		return;
	}
	vfree(mem);
}

void hk_exit_register(struct hk_exit_ops *ops)
{
	struct hk_exit_ops *ent;
	unsigned long flags;

	if (!ops || !ops->exit)
		return;
	spin_lock_irqsave(&g_exit_lock, flags);
	list_for_each_entry(ent, &g_exit_ops, list) {
		if (ent == ops) {
			spin_unlock_irqrestore(&g_exit_lock, flags);
			return;
		}
	}
	list_add_tail(&ops->list, &g_exit_ops);
	spin_unlock_irqrestore(&g_exit_lock, flags);
}

__nocfi noinline unsigned long hk_nocfi_call0(unsigned long fn)
{
	unsigned long (*callee)(void) = (unsigned long (*)(void))fn;

	if (!fn)
		return 0;
	return callee();
}

__nocfi noinline unsigned long hk_nocfi_call1(unsigned long fn,
					      unsigned long a0)
{
	unsigned long (*callee)(unsigned long) =
		(unsigned long (*)(unsigned long))fn;

	if (!fn)
		return 0;
	return callee(a0);
}

__nocfi noinline unsigned long hk_nocfi_call2(unsigned long fn,
					      unsigned long a0,
					      unsigned long a1)
{
	unsigned long (*callee)(unsigned long, unsigned long) =
		(unsigned long (*)(unsigned long, unsigned long))fn;

	if (!fn)
		return 0;
	return callee(a0, a1);
}

__nocfi noinline unsigned long hk_nocfi_call3(unsigned long fn,
					      unsigned long a0,
					      unsigned long a1,
					      unsigned long a2)
{
	unsigned long (*callee)(unsigned long, unsigned long, unsigned long) =
		(unsigned long (*)(unsigned long, unsigned long,
				   unsigned long))fn;

	if (!fn)
		return 0;
	return callee(a0, a1, a2);
}

__nocfi noinline unsigned long hk_nocfi_call4(unsigned long fn,
					      unsigned long a0,
					      unsigned long a1,
					      unsigned long a2,
					      unsigned long a3)
{
	unsigned long (*callee)(unsigned long, unsigned long, unsigned long,
				unsigned long) =
		(unsigned long (*)(unsigned long, unsigned long,
				   unsigned long, unsigned long))fn;

	if (!fn)
		return 0;
	return callee(a0, a1, a2, a3);
}

__nocfi noinline unsigned long hk_nocfi_call5(unsigned long fn,
					      unsigned long a0,
					      unsigned long a1,
					      unsigned long a2,
					      unsigned long a3,
					      unsigned long a4)
{
	unsigned long (*callee)(unsigned long, unsigned long, unsigned long,
				unsigned long, unsigned long) =
		(unsigned long (*)(unsigned long, unsigned long,
				   unsigned long, unsigned long,
				   unsigned long))fn;

	if (!fn)
		return 0;
	return callee(a0, a1, a2, a3, a4);
}

__nocfi noinline unsigned long hk_nocfi_call6(unsigned long fn,
					      unsigned long a0,
					      unsigned long a1,
					      unsigned long a2,
					      unsigned long a3,
					      unsigned long a4,
					      unsigned long a5)
{
	unsigned long (*callee)(unsigned long, unsigned long, unsigned long,
				unsigned long, unsigned long,
				unsigned long) =
		(unsigned long (*)(unsigned long, unsigned long,
				   unsigned long, unsigned long,
				   unsigned long, unsigned long))fn;

	if (!fn)
		return 0;
	return callee(a0, a1, a2, a3, a4, a5);
}

__nocfi noinline unsigned long hk_nocfi_call7(unsigned long fn,
					      unsigned long a0,
					      unsigned long a1,
					      unsigned long a2,
					      unsigned long a3,
					      unsigned long a4,
					      unsigned long a5,
					      unsigned long a6)
{
	unsigned long (*callee)(unsigned long, unsigned long, unsigned long,
				unsigned long, unsigned long, unsigned long,
				unsigned long) =
		(unsigned long (*)(unsigned long, unsigned long,
				   unsigned long, unsigned long,
				   unsigned long, unsigned long,
				   unsigned long))fn;

	if (!fn)
		return 0;
	return callee(a0, a1, a2, a3, a4, a5, a6);
}

__nocfi noinline unsigned long hk_nocfi_call8(unsigned long fn,
					      unsigned long a0,
					      unsigned long a1,
					      unsigned long a2,
					      unsigned long a3,
					      unsigned long a4,
					      unsigned long a5,
					      unsigned long a6,
					      unsigned long a7)
{
	unsigned long (*callee)(unsigned long, unsigned long, unsigned long,
				unsigned long, unsigned long, unsigned long,
				unsigned long, unsigned long) =
		(unsigned long (*)(unsigned long, unsigned long,
				   unsigned long, unsigned long,
				   unsigned long, unsigned long,
				   unsigned long, unsigned long))fn;

	if (!fn)
		return 0;
	return callee(a0, a1, a2, a3, a4, a5, a6, a7);
}

/* a compiler writes at most a bti and a pac prologue, so four words cover every
 * entry; an entry whose first four words are all pads has no body behind them */
#define HK_PAD_MAX 4

int hk_kprobe_adjust_pad(unsigned long addr, void *arg, unsigned long *out)
{
	unsigned int i;

	(void)arg;
	if (!addr || !out)
		return -EINVAL;
	for (i = 0; i < HK_PAD_MAX; i++) {
		u32 insn;

		if (copy_from_kernel_nofault(&insn, (const void *)addr,
					     sizeof(insn)))
			return -EFAULT;
		if (!hk_insn_is_pad(insn))
			break;
		addr += 4;
	}
	if (i == HK_PAD_MAX)
		return -EOPNOTSUPP;
	*out = addr;
	return 0;
}

int hk_env_init(const struct hk_env *env)
{
	struct hk_env in;
	int ret;

	if (!env)
		return -EINVAL;
	ret = hk_struct_in(&in, sizeof(in), env, env->size,
			   offsetofend(struct hk_env, resolve));
	if (ret)
		return ret;
	if (!in.resolve)
		return -EINVAL;
	if ((!!in.alloc_exec) != (!!in.free_exec)) {
		return -EINVAL;
	}
	if (in.flags & ~HK_ENV_F_LM_DIRECT) {
		return -EINVAL;
	}
	if (g_cfg.resolve && !READ_ONCE(g_exiting)) {
		return -EALREADY;
	}

	g_cfg = in;
	WRITE_ONCE(g_vmalloc_node_range, NULL);
	WRITE_ONCE(g_synchronize_rcu_tasks, NULL);
	WRITE_ONCE(g_exiting, false);
	WRITE_ONCE(g_teardown, false);
	hk_patch_set_write(in.write);
	hk_patch_init();
	hk_log(HK_LOG_INFO, "init\n");
	return 0;
}

#ifndef HK_NO_COMPAT
int hk_init(const struct hk_cfg *cfg)
{
	struct hk_env env;

	if (!cfg)
		return -EINVAL;

	memset(&env, 0, sizeof(env));
	env.size = sizeof(env);
	env.resolve = cfg->resolve;
	env.resolve_next = cfg->resolve_next;
	env.write = cfg->write;
	return hk_env_init(&env);
}
#endif

/*
 * the default notice is a warning, the level this library uses for a condition it
 * refused and carried on from: the mistake belongs to the caller of the hook, not
 * to the kernel, and a caller that wants it louder escalates in its own sink
 */
static void hk_notice_print(enum hk_notice what, const char *detail)
{
	static const char *const names[] = {
		"free before disable",
		"relo table",
	};

	hk_log(HK_LOG_WARN, "%s: %s\n",
	       what < ARRAY_SIZE(names) ? names[what] : "notice",
	       detail ? detail : "");
}

static hk_notify_fn g_notify = hk_notice_print;

void hk_notice_set(hk_notify_fn fn)
{
	WRITE_ONCE(g_notify, fn);
}

__nocfi noinline void hk_notice(enum hk_notice what, const char *detail)
{
	hk_notify_fn fn = READ_ONCE(g_notify);

	if (fn)
		fn(what, detail);
}

/*
 * the call inside is indirect and cfi is off for it, and noinline is the other
 * half of that: an inline would move the call into whatever caller lto picked, and
 * the check __nocfi turned off would come back with it
 */
__nocfi noinline void hk_wait_tasks_rcu(void)
{
	hk_synchronize_rcu_tasks_fn fn = READ_ONCE(g_synchronize_rcu_tasks);

	if (!fn) {
		fn = (hk_synchronize_rcu_tasks_fn)
			hk_resolve("synchronize_rcu_tasks");
		if (!fn) {
			pr_warn_once("[lkmhook] no synchronize_rcu_tasks, trampoline may be live\n");
			return;
		}
		WRITE_ONCE(g_synchronize_rcu_tasks, fn);
	}
	fn();
}

static __nocfi noinline void hk_run_exit_ops(void)
{
	struct hk_exit_ops *ops;
	struct list_head *cursor;
	struct list_head *pos;
	unsigned long flags;
	void (*fns_stack[HK_EXIT_BATCH_MAX])(void);
	void (**fns)(void) = fns_stack;
	size_t total = 0;
	size_t actual = 0;
	size_t count = 0;
	size_t i;
	bool allocated = false;

	spin_lock_irqsave(&g_exit_lock, flags);
	list_for_each_entry(ops, &g_exit_ops, list) {
		if (ops->exit) {
			total++;
		}
	}
	spin_unlock_irqrestore(&g_exit_lock, flags);

	if (total > ARRAY_SIZE(fns_stack)) {
		fns = kmalloc_array(total, sizeof(*fns), GFP_KERNEL);
		if (fns) {
			allocated = true;
		}
	}
	if (allocated || total <= ARRAY_SIZE(fns_stack)) {
		spin_lock_irqsave(&g_exit_lock, flags);
		list_for_each_entry(ops, &g_exit_ops, list) {
			if (ops->exit) {
				actual++;
			}
		}
		if (actual <= (allocated ? total : ARRAY_SIZE(fns_stack))) {
			count = 0;
			list_for_each_entry_reverse(ops, &g_exit_ops, list) {
				if (ops->exit) {
					fns[count++] = ops->exit;
				}
			}
			spin_unlock_irqrestore(&g_exit_lock, flags);
			for (i = 0; i < count; i++) {
				fns[i]();
			}
			if (allocated) {
				kfree(fns);
			}
			return;
		}
		spin_unlock_irqrestore(&g_exit_lock, flags);
	}
	if (allocated) {
		kfree(fns);
	}

	/* drain callbacks in reverse batches */
	spin_lock_irqsave(&g_exit_lock, flags);
	cursor = g_exit_ops.prev;
	spin_unlock_irqrestore(&g_exit_lock, flags);
	while (cursor != &g_exit_ops) {
		count = 0;
		spin_lock_irqsave(&g_exit_lock, flags);
		while (cursor != &g_exit_ops && count < ARRAY_SIZE(fns_stack)) {
			pos = cursor;
			cursor = cursor->prev;
			ops = list_entry(pos, struct hk_exit_ops, list);
			if (ops->exit) {
				fns_stack[count++] = ops->exit;
			}
		}
		spin_unlock_irqrestore(&g_exit_lock, flags);
		for (i = 0; i < count; i++) {
			fns_stack[i]();
		}
	}
}

static __nocfi noinline unsigned int hk_sum_exit_pending(void)
{
	struct hk_exit_ops *ops;
	unsigned long flags;
	unsigned int (*fns[HK_EXIT_BATCH_MAX])(void);
	unsigned int count;
	unsigned int total = 0;
	unsigned int i;
	size_t skip = 0;

	for (;;) {
		size_t seen = 0;

		count = 0;
		spin_lock_irqsave(&g_exit_lock, flags);
		list_for_each_entry(ops, &g_exit_ops, list) {
			if (!ops->pending) {
				continue;
			}
			if (seen++ < skip) {
				continue;
			}
			fns[count++] = ops->pending;
			if (count == ARRAY_SIZE(fns)) {
				break;
			}
		}
		spin_unlock_irqrestore(&g_exit_lock, flags);
		if (!count) {
			break;
		}
		for (i = 0; i < count; i++) {
			total += fns[i]();
		}
		if (count < ARRAY_SIZE(fns)) {
			break;
		}
		skip += count;
	}
	return total;
}

static unsigned int hk_all_pending(void)
{
	return hk_inline_pending() + hk_kprobe_pending() +
	       hk_kretprobe_pending() + hk_redir_pending() +
	       hk_redir_inflight() + hk_sum_exit_pending();
}

unsigned int hk_env_pending(void)
{
	return hk_all_pending();
}

u32 hk_env_flags(void)
{
	return READ_ONCE(g_cfg.flags);
}

void hk_env_exit(void)
{
	WRITE_ONCE(g_exiting, true);
	WRITE_ONCE(g_teardown, true);
	hk_run_exit_ops();
	hk_kprobe_exit();
	hk_kretprobe_exit();
	hk_inline_exit();
	WRITE_ONCE(g_teardown, false);
	hk_log(HK_LOG_INFO, "exit\n");
}

void hk_env_wait_exit(void)
{
	unsigned int left;

	for (;;) {
		left = hk_all_pending();
		if (!left)
			break;
		hk_log(HK_LOG_WARN, "exit blocked, %u hook(s) still live\n",
		       left);
		ssleep(60);
		hk_env_exit();
	}
	hk_log(HK_LOG_INFO, "exit clean\n");
	memset(&g_cfg, 0, sizeof(g_cfg));
	hk_patch_set_write(NULL);
	WRITE_ONCE(g_exiting, false);
}

#ifndef HK_NO_COMPAT
void hk_exit(void)
{
	hk_env_exit();
}

void hk_exit_block(void)
{
	hk_env_wait_exit();
}
#endif
