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

/*
 * the body of a function whose address was taken is named name$type on a clang cfi
 * build, and the suffix is not something a caller can know. the walk that used to
 * find it goes through the kernel's symbol iterator, whose callback is four
 * arguments on one kernel and three on another, and passing the wrong one is a cfi
 * failure rather than a wrong answer. the stub the plain symbol names is a branch to
 * that body, so the body is reached by following it, which costs no callback and no
 * allocation and therefore also works from a probe handler
 */
#define HK_STUB_FOLLOW 8

static u32 hk_read_insn(unsigned long addr)
{
	u32 insn = 0;

	if (copy_from_kernel_nofault(&insn, (const void *)addr, sizeof(insn)))
		return 0;
	return insn;
}

static unsigned long __nocfi hk_follow_stub(unsigned long addr)
{
	int i;

	for (i = 0; i < HK_STUB_FOLLOW; i++) {
		u32 insn = hk_read_insn(addr);
		long disp;

		if (!insn)
			return 0;
		if (hk_insn_is_bti(insn)) {
			addr += 4;
			continue;
		}
		/* a bare branch at the entry is the stub the cfi build leaves behind */
		if ((insn & 0xFC000000) != 0x14000000)
			return addr;
		disp = (long)(insn & 0x03FFFFFF) << 2;
		if (disp & (1L << 27))
			disp |= ~((1L << 28) - 1);
		addr += disp;
	}
	return 0;
}

static unsigned long __nocfi hk_resolve_cfi(const char *name)
{
	unsigned long addr = 0;

	/* asking hk_resolve here would ask this function again */
	if (g_cfg.resolve && (!g_exiting || g_teardown))
		addr = g_cfg.resolve(name);
	if (!addr || !hk_addr_valid(addr))
		return 0;
	return hk_follow_stub(addr);
}

__nocfi noinline unsigned long hk_resolve(const char *name)
{
	unsigned long addr;

	if (!name)
		return 0;
	if (g_cfg.resolve && (!g_exiting || g_teardown)) {
		addr = g_cfg.resolve(name);
		if (addr && hk_addr_valid(addr))
			return addr;
	}
	addr = hk_resolve_cfi(name);
	if (addr && hk_addr_valid(addr))
		return addr;
	return 0;
}

__nocfi noinline unsigned long hk_resolve_next(unsigned long addr)
{
	unsigned long next;

	if (!addr) {
		return 0;
	}
	if (g_cfg.resolve_next && (!g_exiting || g_teardown)) {
		next = g_cfg.resolve_next(addr);
		if (next && hk_addr_valid(next) && next > addr) {
			return next;
		}
	}
	return 0;
}

__nocfi noinline bool hk_addr_valid(unsigned long v)
{
	if (g_cfg.addr_valid && (!g_exiting || g_teardown))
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

	if (g_cfg.log && !g_exiting) {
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

__nocfi noinline void *hk_exec_alloc(size_t size)
{
	hk_vmalloc_node_range_fn fn;
	const char *name = "__vmalloc_node_range";

	if (!size)
		return NULL;
	if (g_cfg.alloc_exec && !g_exiting)
		return g_cfg.alloc_exec(size, g_cfg.alloc_arg);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	name = "__vmalloc_node_range_noprof";
#endif
	fn = (hk_vmalloc_node_range_fn)hk_resolve(name);
	if (!fn || !hk_addr_valid((unsigned long)fn))
		return NULL;
	return fn(size, 1, VMALLOC_START, VMALLOC_END,
		  GFP_KERNEL | __GFP_NOWARN, PAGE_KERNEL_EXEC,
		  VM_FLUSH_RESET_PERMS, NUMA_NO_NODE,
		  __builtin_return_address(0));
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
	if ((!!in.alloc_exec) != (!!in.free_exec))
		return -EINVAL;
	if (g_cfg.resolve && !g_exiting)
		return -EALREADY;

	g_cfg = in;
	g_exiting = false;
	g_teardown = false;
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

typedef void (*hk_synchronize_rcu_tasks_fn)(void);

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
	hk_synchronize_rcu_tasks_fn fn;
	unsigned long sym = hk_resolve("synchronize_rcu_tasks");

	if (!sym || !hk_addr_valid(sym)) {
		pr_warn_once("[lkmhook] synchronize_rcu_tasks not found, "
			     "a freed trampoline may still be running\n");
		return;
	}
	fn = (hk_synchronize_rcu_tasks_fn)sym;
	fn();
}

static __nocfi noinline void hk_run_exit_ops(void)
{
	struct hk_exit_ops *ops;
	unsigned long flags;
	void (*fns[16])(void);
	unsigned int count = 0;
	unsigned int i;

	spin_lock_irqsave(&g_exit_lock, flags);
	list_for_each_entry(ops, &g_exit_ops, list) {
		if (ops->exit && count < ARRAY_SIZE(fns))
			fns[count++] = ops->exit;
	}
	spin_unlock_irqrestore(&g_exit_lock, flags);

	for (i = 0; i < count; i++)
		fns[i]();
}

static __nocfi noinline unsigned int hk_sum_exit_pending(void)
{
	struct hk_exit_ops *ops;
	unsigned long flags;
	unsigned int (*fns[16])(void);
	unsigned int count = 0;
	unsigned int total = 0;
	unsigned int i;

	spin_lock_irqsave(&g_exit_lock, flags);
	list_for_each_entry(ops, &g_exit_ops, list) {
		if (ops->pending && count < ARRAY_SIZE(fns))
			fns[count++] = ops->pending;
	}
	spin_unlock_irqrestore(&g_exit_lock, flags);

	for (i = 0; i < count; i++)
		total += fns[i]();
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

void hk_env_exit(void)
{
	g_exiting = true;
	g_teardown = true;
	hk_run_exit_ops();
	hk_kprobe_exit();
	hk_kretprobe_exit();
	hk_inline_exit();
	g_teardown = false;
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
	g_exiting = false;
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
