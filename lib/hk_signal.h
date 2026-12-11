// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef LKMHOOK_HK_SIGNAL_H
#define LKMHOOK_HK_SIGNAL_H

#include <linux/list.h>
#include <linux/types.h>

#include "hk.h"

#define HK_SIGNAL_MAX_ARG		8U
#define HK_SIGNAL_DEFAULT_REGS_ARG	3U

struct pt_regs;

struct hk_signal_ctx {
	int signal;
	unsigned long pc;
	struct pt_regs *regs;
	void *priv;
};

typedef void (*hk_signal_fn)(const struct hk_signal_ctx *ctx);

struct hk_signal_rule_cfg {
	u32 size;
	unsigned long start;
	unsigned long end;
	hk_signal_fn fn;
	void *priv;
};

#define HK_SIGNAL_RULE_CFG_INIT { .size = sizeof(struct hk_signal_rule_cfg) }

struct hk_signal_rule {
	struct list_head list;
	unsigned long start;
	unsigned long end;
	hk_signal_fn fn;
	void *priv;
	bool active;
};

struct hk_signal_cfg {
	u32 size;
	u32 flags;
	const char *target_sym;
	unsigned long target_addr;
	unsigned int sig_arg;
	unsigned int regs_arg;
	bool regs_arg_set;
	hk_probe_adjust_fn adjust;
	void *adjust_arg;
};

#define HK_SIGNAL_CFG_INIT { .size = sizeof(struct hk_signal_cfg) }

struct hk_signal_info {
	u32 size;
	unsigned long addr;
	u32 insns[2];
	bool resolved;
	bool readable;
	bool has_pad;
	bool armed;
};

#define HK_SIGNAL_INFO_INIT { .size = sizeof(struct hk_signal_info) }

int hk_signal_add(struct hk_signal_rule *rule,
		  const struct hk_signal_rule_cfg *cfg);
int hk_signal_remove(struct hk_signal_rule *rule);
int hk_signal_inspect(const char *sym, unsigned long addr,
		      struct hk_signal_info *out);
int hk_signal_install(const struct hk_signal_cfg *cfg);
int hk_signal_uninstall(void);

#ifdef HK_NO_SIGNAL
static inline void hk_signal_exit(void) { }
static inline unsigned int hk_signal_pending(void) { return 0; }
#else
void hk_signal_exit(void);
unsigned int hk_signal_pending(void);
#endif

#endif
