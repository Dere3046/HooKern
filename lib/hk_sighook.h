// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef LKMHOOK_HK_SIGHOOK_H
#define LKMHOOK_HK_SIGHOOK_H

#include <linux/types.h>

struct hk_sighook_context {
	int signal;
	unsigned long pc;
	struct pt_regs *regs;
	void *priv;
};

typedef void (*hk_sighook_fn)(const struct hk_sighook_context *ctx);

/*
 * register an address interval. a process whose interrupted pc falls inside
 * [start, end) has fn called for every signal delivered to it before the kernel
 * builds the frame, so ctx->regs is the interrupted register file the signal
 * will be entered with and editing it redirects the handler. the delivery runs
 * afterwards either way
 *
 * intervals may not overlap, -EEXIST names the one in the way, the table is a
 * list and has no fixed capacity. fn runs from the kprobe pre handler of the
 * delivery path: preemption is off and sleeping is not allowed there, a
 * consumer that has to block queues work instead. the registration alone arms
 * nothing, hk_sighook_install registers the probes
 */
#ifndef HK_NO_COMPAT
int hk_sighook_add(unsigned long start, unsigned long end, hk_sighook_fn fn,
		   void *priv);
void hk_sighook_del(hk_sighook_fn fn);
int hk_sighook_probe(char *out, size_t len);
int hk_sighook_install(void);
#endif

#ifdef HK_NO_SIGHOOK
static inline void hk_sighook_exit(void) { }
static inline unsigned int hk_sighook_pending(void) { return 0; }
#else
void hk_sighook_exit(void);
unsigned int hk_sighook_pending(void);
#endif
#endif
