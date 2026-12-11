// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include <uapi/linux/android/binder.h>

#include "hk.h"
#include "hk_binder.h"
#ifndef HK_NO_CFI
#include "hk_cfi.h"
#endif

/* lifecycle control precedes the tracking lock */
static DEFINE_MUTEX(g_binder_ctl_lock);
static DEFINE_MUTEX(g_binder_lock);
static LIST_HEAD(g_binders);
static bool g_binder_exit_reg;
#ifndef HK_NO_CFI
static unsigned int g_binder_cfi_refs;
#endif

static struct hk_exit_ops g_binder_exit_ops = {
	.exit = hk_binder_exit,
	.pending = hk_binder_pending,
};

static void hk_binder_ensure_exit(void)
{
	if (g_binder_exit_reg)
		return;
	g_binder_exit_reg = true;
	hk_exit_register(&g_binder_exit_ops);
}

static void hk_binder_track(struct hk_binder *b)
{
	hk_binder_ensure_exit();
	b->inited = true;
	mutex_lock(&g_binder_lock);
	if (!b->tracked) {
		list_add_tail(&b->list, &g_binders);
		b->tracked = true;
	}
	mutex_unlock(&g_binder_lock);
}

static void hk_binder_uapi_layout(struct hk_binder_layout *out)
{
	memset(out, 0, sizeof(*out));
	out->size = sizeof(*out);
	out->struct_size = sizeof(struct binder_transaction_data);
	out->code_off = offsetof(struct binder_transaction_data, code);
	out->flags_off = offsetof(struct binder_transaction_data, flags);
	out->data_size_off = offsetof(struct binder_transaction_data, data_size);
	out->offsets_size_off =
		offsetof(struct binder_transaction_data, offsets_size);
	out->target_handle_off =
		offsetof(struct binder_transaction_data, target.handle);
	out->sender_pid_off =
		offsetof(struct binder_transaction_data, sender_pid);
	out->sender_euid_off =
		offsetof(struct binder_transaction_data, sender_euid);
	out->buffer_ptr_off =
		offsetof(struct binder_transaction_data, data.ptr.buffer);
}

static void hk_binder_enter(struct hk_binder *b)
{
	atomic_inc(&b->active);
}

static void hk_binder_leave(struct hk_binder *b)
{
	if (atomic_dec_and_test(&b->active)) {
		wake_up_all(&b->idle_wq);
	}
}

static void hk_binder_wait_idle(struct hk_binder *b)
{
	while (atomic_read(&b->active) > 0) {
		wait_event_timeout(b->idle_wq, atomic_read(&b->active) == 0,
				   msecs_to_jiffies(HK_BINDER_IDLE_TIMEOUT_MS));
	}
}

#ifndef HK_NO_CFI
static int hk_binder_restore_cfi(struct hk_binder *b)
{
	int ret;

	if (!b->cfi_patched) {
		return 0;
	}
	if (g_binder_cfi_refs == 1) {
		ret = hk_cfi_restore();
		if (ret) {
			return ret;
		}
	}
	g_binder_cfi_refs--;
	b->cfi_patched = false;
	return 0;
}
#endif

typedef long (*hk_copy_user_nofault_fn)(void *dst, const void __user *src,
					size_t size);

static __nocfi noinline long hk_copy_from_user_nofault(void *dst,
						       const void __user *src,
						       size_t size)
{
	static hk_copy_user_nofault_fn cached;
	hk_copy_user_nofault_fn fn = READ_ONCE(cached);

	if (!fn) {
		fn = (hk_copy_user_nofault_fn)
			hk_resolve("copy_from_user_nofault");
		if (!fn) {
			return -EOPNOTSUPP;
		}
		WRITE_ONCE(cached, fn);
	}
	return fn(dst, src, size);
}

static int hk_binder_read_field(const void *base, u32 struct_sz, u32 off,
				void *dst, size_t len)
{
	if (struct_sz && off + len > struct_sz)
		return -EFAULT;
	return copy_from_kernel_nofault(dst, (const char *)base + off, len);
}

static __nocfi noinline void hk_binder_dispatch_ioctl(struct hk_binder *b,
						      void *filp,
						      unsigned int cmd,
						      unsigned long arg)
{
	hk_binder_enter(b);
	if (!READ_ONCE(b->draining) && b->cb.ioctl)
		b->cb.ioctl(b->cb.priv, filp, cmd, arg);
	hk_binder_leave(b);
}

static __nocfi noinline void hk_binder_dispatch_copy(struct hk_binder *b,
						     void *alloc, void *buffer,
						     unsigned long buffer_offset,
						     const void __user *from,
						     size_t bytes)
{
	hk_binder_enter(b);
	if (!READ_ONCE(b->draining) && b->cb.copy_from_user)
		b->cb.copy_from_user(b->cb.priv, alloc, buffer,
				     buffer_offset, from, bytes);
	hk_binder_leave(b);
}

static __nocfi noinline void hk_binder_dispatch_tx(struct hk_binder *b,
						   const void *tr)
{
	struct hk_binder_transaction_event ev;
	u64 buf_ptr = 0;
	u32 code = 0;
	u32 fl = 0;
	u64 dsz = 0;
	u64 osz = 0;
	u32 th = 0;
	u32 pid = 0;
	u32 euid = 0;
	size_t len = 0;

	hk_binder_enter(b);
	if (READ_ONCE(b->draining) || !b->cb.transaction)
		goto out;

	memset(&ev, 0, sizeof(ev));
	if (tr && hk_addr_valid((unsigned long)tr)) {
		u32 ssz = b->layout.struct_size;

		if (!hk_binder_read_field(tr, ssz, b->layout.code_off, &code,
					  sizeof(code)))
			ev.code = code;
		if (!hk_binder_read_field(tr, ssz, b->layout.flags_off, &fl,
					  sizeof(fl)))
			ev.flags = fl;
		if (!hk_binder_read_field(tr, ssz, b->layout.data_size_off,
					  &dsz, sizeof(dsz)))
			ev.data_size = dsz;
		if (!hk_binder_read_field(tr, ssz, b->layout.offsets_size_off,
					  &osz, sizeof(osz)))
			ev.offsets_size = osz;
		if (!hk_binder_read_field(tr, ssz, b->layout.target_handle_off,
					  &th, sizeof(th)))
			ev.target_handle = th;
		if (!hk_binder_read_field(tr, ssz, b->layout.sender_pid_off,
					  &pid, sizeof(pid)))
			ev.sender_pid = pid;
		if (!hk_binder_read_field(tr, ssz, b->layout.sender_euid_off,
					  &euid, sizeof(euid)))
			ev.sender_euid = euid;
		if (!hk_binder_read_field(tr, ssz, b->layout.buffer_ptr_off,
					  &buf_ptr, sizeof(buf_ptr)) &&
		    ev.data_size && buf_ptr) {
			const void __user *src =
				(const void __user *)(uintptr_t)buf_ptr;

			len = min_t(size_t, ev.data_size, HK_BINDER_MAX_PAYLOAD);
			if (in_atomic() || irqs_disabled()) {
				if (hk_copy_from_user_nofault(ev.payload, src, len)) {
					memset(ev.payload, 0,
					       sizeof(ev.payload));
					len = 0;
					ev.payload_truncated = true;
				} else {
					ev.payload_truncated =
						ev.data_size >
						HK_BINDER_MAX_PAYLOAD;
				}
			} else if (copy_from_user(ev.payload, src, len)) {
				memset(ev.payload, 0, sizeof(ev.payload));
				len = 0;
				ev.payload_truncated = true;
			} else {
				ev.payload_truncated =
					ev.data_size > HK_BINDER_MAX_PAYLOAD;
			}
		}
	}
	ev.payload_len = len;
	b->cb.transaction(b->cb.priv, &ev);
out:
	hk_binder_leave(b);
}

static int hk_binder_ioctl_decide(struct hk_inline_regs *regs, void *arg)
{
	hk_binder_dispatch_ioctl(arg, (void *)regs->x[0],
				 (unsigned int)regs->x[1], regs->x[2]);
	return 0;
}

static int hk_binder_copy_decide(struct hk_inline_regs *regs, void *arg)
{
	hk_binder_dispatch_copy(arg, (void *)regs->x[0], (void *)regs->x[1],
				regs->x[2], (const void __user *)regs->x[3],
				(size_t)regs->x[4]);
	return 0;
}

static int hk_binder_tx_decide(struct hk_inline_regs *regs, void *arg)
{
	hk_binder_dispatch_tx(arg, (const void *)regs->x[2]);
	return 0;
}

#ifndef HK_NO_KPROBE
static int hk_binder_ioctl_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct hk_hook *h = container_of(p, struct hk_hook, u.kp.kp.kp);
	struct hk_binder *b = container_of(h, struct hk_binder, ioctl_hook);

	hk_binder_dispatch_ioctl(b, (void *)hk_regs_arg(regs, 0),
				 (unsigned int)hk_regs_arg(regs, 1),
				 hk_regs_arg(regs, 2));
	return 0;
}

static int hk_binder_copy_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct hk_hook *h = container_of(p, struct hk_hook, u.kp.kp.kp);
	struct hk_binder *b = container_of(h, struct hk_binder, copy_hook);

	hk_binder_dispatch_copy(b, (void *)hk_regs_arg(regs, 0),
				(void *)hk_regs_arg(regs, 1),
				hk_regs_arg(regs, 2),
				(const void __user *)hk_regs_arg(regs, 3),
				(size_t)hk_regs_arg(regs, 4));
	return 0;
}

static int hk_binder_tx_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct hk_hook *h = container_of(p, struct hk_hook, u.kp.kp.kp);
	struct hk_binder *b = container_of(h, struct hk_binder, tx_hook);

	hk_binder_dispatch_tx(b, (const void *)hk_regs_arg(regs, 2));
	return 0;
}
#endif

static int hk_binder_install_one(struct hk_binder *b, struct hk_hook *h,
				 const char *sym, unsigned long addr,
				 int (*decide)(struct hk_inline_regs *regs,
					       void *arg),
				 kprobe_pre_handler_t pre,
				 const struct hk_binder_cfg *in)
{
	struct hk_hook_cfg cfg;

	memset(&cfg, 0, sizeof(cfg));
	cfg.size = sizeof(cfg);
	cfg.name = sym;
	cfg.addr = addr;
	cfg.arg = b;
	cfg.adjust = hk_kprobe_adjust_pad;
	cfg.mode = in->mode ? in->mode : HK_HOOK_INLINE;
	if (cfg.mode == HK_HOOK_INLINE) {
		cfg.decide = decide;
	} else if (cfg.mode == HK_HOOK_KPROBE) {
		cfg.pre = pre;
	} else {
		cfg.decide = decide;
		cfg.pre = pre;
	}
	if (in->flags & HK_BINDER_F_ALLOW_PAC)
		cfg.flags |= HK_HOOK_F_ALLOW_PAC;
	cfg.write = in->write;
	return hk_hook_install(h, &cfg);
}

static int hk_binder_install_locked(struct hk_binder *b,
				    const struct hk_binder_cfg *cfg)
{
	struct hk_binder_cfg in;
	struct hk_binder_layout lay;
	kprobe_pre_handler_t ioctl_pre = NULL;
	kprobe_pre_handler_t copy_pre = NULL;
	kprobe_pre_handler_t tx_pre = NULL;
	const char *ioctl_sym;
	const char *copy_sym;
	const char *tx_sym;
	int rret;
	int ret;

#ifndef HK_NO_KPROBE
	ioctl_pre = hk_binder_ioctl_pre;
	copy_pre = hk_binder_copy_pre;
	tx_pre = hk_binder_tx_pre;
#endif
	if (!b || !cfg) {
		return -EINVAL;
	}
	if (b->inited) {
		return -EALREADY;
	}

	ret = hk_struct_in(&in, sizeof(in), cfg, cfg->size, sizeof(u32));
	if (ret) {
		return ret;
	}
	if (!in.cb) {
		return -EINVAL;
	}

	if (in.layout) {
		ret = hk_struct_in(&lay, sizeof(lay), in.layout,
				   in.layout->size, sizeof(u32));
		if (ret) {
			return ret;
		}
		if (lay.use_uapi_default) {
			hk_binder_uapi_layout(&lay);
		}
	} else {
		hk_binder_uapi_layout(&lay);
	}

	memset(b, 0, sizeof(*b));
	b->cb = *in.cb;
	b->layout = lay;
	b->flags = in.flags;
	atomic_set(&b->active, 0);
	init_waitqueue_head(&b->idle_wq);

	if (in.flags & HK_BINDER_F_CFI_BYPASS) {
#ifndef HK_NO_CFI
		struct hk_cfi_cfg ccfg = HK_CFI_CFG_INIT;
		u32 patched = 0;

		ccfg.write = in.write;
		ccfg.patched_out = &patched;
		ret = hk_cfi_patch(&ccfg);
		if (ret) {
			if (patched && !g_binder_cfi_refs) {
				(void)hk_cfi_restore();
			}
			return ret;
		}
		b->cfi_patched = true;
		g_binder_cfi_refs++;
#else
		return -EOPNOTSUPP;
#endif
	}

	ioctl_sym = in.ioctl_sym ? in.ioctl_sym : "binder_ioctl";
	copy_sym = in.copy_sym ? in.copy_sym :
				 "binder_alloc_copy_user_to_buffer";
	tx_sym = in.tx_sym ? in.tx_sym : "binder_transaction";

	ret = hk_binder_install_one(b, &b->ioctl_hook,
				    in.ioctl_addr ? NULL : ioctl_sym,
				    in.ioctl_addr, hk_binder_ioctl_decide,
				    ioctl_pre, &in);
	if (ret) {
		goto err_ioctl;
	}

	ret = hk_binder_install_one(b, &b->copy_hook,
				    in.copy_addr ? NULL : copy_sym,
				    in.copy_addr, hk_binder_copy_decide,
				    copy_pre, &in);
	if (ret) {
		goto err_copy;
	}

	ret = hk_binder_install_one(b, &b->tx_hook,
				    in.tx_addr ? NULL : tx_sym,
				    in.tx_addr, hk_binder_tx_decide,
				    tx_pre, &in);
	if (!ret) {
		b->has_tx = true;
	} else if ((in.flags & HK_BINDER_F_OPTIONAL_TX) &&
		   (ret == -ENOENT || ret == -ENODATA)) {
		ret = 0;
	} else {
		goto err_tx;
	}

	hk_binder_track(b);
	hk_log(HK_LOG_INFO, "binder trace installed\n");
	return 0;

err_tx:
	WRITE_ONCE(b->draining, true);
	b->has_tx = READ_ONCE(b->tx_hook.state) != HK_HOOK_IDLE;
	rret = hk_hook_remove(&b->tx_hook);
	if (rret) {
		goto err_pending;
	}
	b->has_tx = false;
err_copy:
	WRITE_ONCE(b->draining, true);
	rret = hk_hook_remove(&b->copy_hook);
	if (rret) {
		goto err_pending;
	}
err_ioctl:
	WRITE_ONCE(b->draining, true);
	rret = hk_hook_remove(&b->ioctl_hook);
	if (rret) {
		goto err_pending;
	}
	hk_wait_tasks_rcu();
	hk_binder_wait_idle(b);
#ifndef HK_NO_CFI
	rret = hk_binder_restore_cfi(b);
	if (rret) {
		goto err_pending;
	}
#endif
	hk_log(HK_LOG_WARN, "binder trace install failed %d\n", ret);
	return ret;

err_pending:
	WRITE_ONCE(b->draining, true);
	hk_binder_track(b);
	hk_log(HK_LOG_WARN,
	       "binder trace install failed %d, rollback pending %d\n",
	       ret, rret);
	return ret;
}

int hk_binder_install(struct hk_binder *b, const struct hk_binder_cfg *cfg)
{
	int ret;

	mutex_lock(&g_binder_ctl_lock);
	ret = hk_binder_install_locked(b, cfg);
	mutex_unlock(&g_binder_ctl_lock);
	return ret;
}

static void hk_binder_disable_hook(struct hk_hook *h, bool enabled, int *first)
{
	int ret;

	if (!enabled || h->state == HK_HOOK_IDLE) {
		return;
	}
	ret = hk_hook_disable(h);
	if (ret && !*first) {
		*first = ret;
	}
}

static void hk_binder_free_hook(struct hk_hook *h, bool enabled, int *first)
{
	int ret;

	if (!enabled || (h->state != HK_HOOK_DISABLED &&
			 h->state != HK_HOOK_PREPARED)) {
		return;
	}
	ret = hk_hook_free(h);
	if (ret && !*first) {
		*first = ret;
	}
}

static int hk_binder_remove_one_locked(struct hk_binder *b)
{
	int first = 0;
#ifndef HK_NO_CFI
	int ret;
#endif

	if (!b || !b->inited) {
		return -EINVAL;
	}

	WRITE_ONCE(b->draining, true);
	hk_binder_disable_hook(&b->tx_hook, b->has_tx, &first);
	hk_binder_disable_hook(&b->copy_hook, true, &first);
	hk_binder_disable_hook(&b->ioctl_hook, true, &first);

	hk_wait_tasks_rcu();
	hk_binder_wait_idle(b);

	hk_binder_free_hook(&b->tx_hook, b->has_tx, &first);
	hk_binder_free_hook(&b->copy_hook, true, &first);
	hk_binder_free_hook(&b->ioctl_hook, true, &first);

#ifndef HK_NO_CFI
	if (!first) {
		ret = hk_binder_restore_cfi(b);
		if (ret) {
			first = ret;
		}
	}
#endif

	if (!first) {
		mutex_lock(&g_binder_lock);
		if (b->tracked) {
			list_del(&b->list);
			b->tracked = false;
		}
		mutex_unlock(&g_binder_lock);
		b->inited = false;
		b->has_tx = false;
		hk_log(HK_LOG_INFO, "binder trace removed\n");
	}
	return first;
}

int hk_binder_remove(struct hk_binder *b)
{
	int ret;

	mutex_lock(&g_binder_ctl_lock);
	ret = hk_binder_remove_one_locked(b);
	mutex_unlock(&g_binder_ctl_lock);
	return ret;
}

unsigned int hk_binder_pending(void)
{
	struct hk_binder *b;
	unsigned int count = 0;

	mutex_lock(&g_binder_lock);
	list_for_each_entry(b, &g_binders, list)
		count++;
	mutex_unlock(&g_binder_lock);
	return count;
}

void hk_binder_exit(void)
{
	struct hk_binder *b;
	struct hk_binder *tmp;

	mutex_lock(&g_binder_ctl_lock);
	list_for_each_entry_safe(b, tmp, &g_binders, list) {
		(void)hk_binder_remove_one_locked(b);
	}
	mutex_unlock(&g_binder_ctl_lock);
}

#ifndef HK_NO_COMPAT
static struct hk_binder g_compat_binder;

int hk_binder_init(const struct hk_binder_callbacks *cb)
{
	struct hk_binder_cfg cfg;

	if (!cb)
		return -EINVAL;

	memset(&cfg, 0, sizeof(cfg));
	cfg.size = sizeof(cfg);
	cfg.flags = HK_BINDER_F_OPTIONAL_TX;
	cfg.cb = cb;
	cfg.mode = HK_HOOK_INLINE;
	return hk_binder_install(&g_compat_binder, &cfg);
}
#endif
