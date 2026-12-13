// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef LKMHOOK_HK_HOOK_H
#define LKMHOOK_HK_HOOK_H

#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/types.h>
#include <linux/xarray.h>

#include "hk.h"
#include "hk_inline.h"
#include "hk_inspect.h"
#include "hk_kprobe.h"
#include "hk_kretprobe.h"
#include "hk_patch.h"

enum hk_hook_mode {
	HK_HOOK_NONE = 0,
	HK_HOOK_INLINE,
	HK_HOOK_KPROBE,
	HK_HOOK_KRETPROBE,
	HK_HOOK_AUTO,
};

enum hk_hook_state {
	HK_HOOK_IDLE = 0,
	HK_HOOK_PREPARED,
	HK_HOOK_LIVE,
	HK_HOOK_DISABLED,
	HK_HOOK_PENDING,
};

#define HK_HOOK_F_ALLOW_PAC		(1U << 0)
#define HK_HOOK_F_NO_FOLLOW		(1U << 1)
#define HK_HOOK_F_HAS_KCFI		(1U << 2)
#define HK_HOOK_F_AUTO_KCFI		(1U << 3)
#define HK_HOOK_F_TASK_GUARD		(1U << 4)
#define HK_HOOK_F_CALLER_GUARD		(1U << 5)
#define HK_HOOK_F_NO_GUARD		(1U << 6)
#define HK_HOOK_F_PIN_MOD		(1U << 7)
#define HK_HOOK_F_FALLBACK		(1U << 8)
#define HK_HOOK_F_NO_FALLBACK		(1U << 9)
#define HK_HOOK_F_NOSAFE_ENTRY		(1U << 10)
#define HK_HOOK_F_NOSAFE_WRITE		(1U << 11)
#define HK_HOOK_F_NOSAFE_PROBE		(1U << 12)
#define HK_HOOK_F_NOSAFE		(HK_HOOK_F_NOSAFE_ENTRY | \
					 HK_HOOK_F_NOSAFE_WRITE | \
					 HK_HOOK_F_NOSAFE_PROBE | \
					 HK_HOOK_F_ALLOW_PAC)

typedef int (*hk_hook_pick_fn)(const struct hk_inspect_info *info,
			       enum hk_hook_mode *out, void *arg);

struct hk_hook_cfg {
	u32 size;
	u32 flags;
	const char *name;
	unsigned long addr;

	void *repl;
	const char *repl_name;
	void *stub;
	const char *stub_name;
	int (*decide)(struct hk_inline_regs *regs, void *arg);
	void *arg;

	kprobe_pre_handler_t pre;
	kretprobe_handler_t entry;
	kretprobe_handler_t ret;
	size_t data_size;
	int maxactive;

	void **orig_out;
	void (*on_orig)(unsigned long orig, void *arg);
	void *orig_arg;

#define HK_HOOK_MAX_CANDS	4

	enum hk_hook_mode mode;
	enum hk_hook_mode order[HK_HOOK_MAX_CANDS];
	hk_hook_pick_fn pick;
	void *pick_arg;

	hk_probe_adjust_fn adjust;
	void *adjust_arg;
	enum hk_inline_ret_mode ret_mode;
	const struct hk_write *write;
	u32 kcfi_id;
};

#define HK_HOOK_CFG_INIT { .size = sizeof(struct hk_hook_cfg) }

struct hk_hook {
	enum hk_hook_state state;
	enum hk_hook_mode mode;
	u32 flags;
	const char *name;
	unsigned long addr;
	unsigned long landed;
	unsigned long orig;
	unsigned long repl;
	bool live_gate;
	bool tracked;
	struct list_head track_list;
	void **orig_out;
	void (*on_orig)(unsigned long orig, void *arg);
	void *orig_arg;
	hk_probe_adjust_fn adjust;
	void *adjust_arg;
	kprobe_pre_handler_t pre;
	kretprobe_handler_t kp_entry;
	kretprobe_handler_t kp_ret;
	size_t kp_data_size;
	int kp_maxactive;
	struct xarray tasks;
	union {
#ifndef HK_NO_INLINE
		struct hk_inline in;
#endif
#ifndef HK_NO_KPROBE
		struct {
			struct hk_kprobe kp;
#ifndef HK_NO_KRETPROBE
			struct hk_kretprobe retp;
#endif
		} kp;
#endif
#ifndef HK_NO_KRETPROBE
		struct hk_kretprobe krp;
#endif
		int dummy;
	} u;
};

int hk_hook_prepare(struct hk_hook *h, const struct hk_hook_cfg *cfg);
int hk_hook_enable(struct hk_hook *h);
int hk_hook_disable(struct hk_hook *h);
int hk_hook_free(struct hk_hook *h);
int hk_hook_install(struct hk_hook *h, const struct hk_hook_cfg *cfg);
int hk_hook_remove(struct hk_hook *h);
bool hk_hook_enter(struct hk_hook *h);
void hk_hook_leave(struct hk_hook *h);
unsigned int hk_hook_pending(void);
unsigned int hk_hook_inflight(void);

#endif
