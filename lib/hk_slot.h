// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef LKMHOOK_HK_SLOT_H
#define LKMHOOK_HK_SLOT_H

#include <linux/types.h>

#include "hk_patch.h"

#define HK_SLOT_F_ATOMIC_ROLLBACK	(1U << 0)

struct hk_slot_item {
	void **slot;
	void *repl;
	void **orig_out;
	int err;
};

int hk_slot_hook(void **slot, void *repl, void **orig_out,
		 const struct hk_write *w);
int hk_slot_remove(void **slot, const struct hk_write *w);
int hk_slot_hook_batch(struct hk_slot_item *items, size_t count, u32 flags,
		       const struct hk_write *w);
int hk_slot_remove_batch(struct hk_slot_item *items, size_t count,
			 const struct hk_write *w);

#ifdef HK_NO_SLOT
static inline void hk_slot_exit(void) { }
static inline unsigned int hk_slot_pending(void) { return 0; }
#else
void hk_slot_exit(void);
unsigned int hk_slot_pending(void);
#endif

#endif
