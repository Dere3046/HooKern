// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef LKMHOOK_HK_CFI_H
#define LKMHOOK_HK_CFI_H

#include <linux/types.h>

#include "hk_patch.h"

#define HK_CFI_MAX_SYMS			16

#define HK_CFI_F_REPORT_FAIL		(1U << 0)
#define HK_CFI_F_FAILURE_HANDLER	(1U << 1)
#define HK_CFI_F_CHECK_FAIL		(1U << 2)
#define HK_CFI_F_UBSAN_ABORT		(1U << 3)
#define HK_CFI_F_UBSAN_FAIL		(1U << 4)
#define HK_CFI_F_SLOWPATH		(1U << 5)
#define HK_CFI_F_SLOWPATH_DIAG		(1U << 6)
#define HK_CFI_F_SLOWPATH_UNDERSCORE	(1U << 7)
#define HK_CFI_F_ALL			0xFFU

struct hk_cfi_entry_info {
	const char *sym;
	unsigned long addr;
	u32 insns[2];
	bool resolved;
	bool readable;
	bool patched;
};

struct hk_cfi_report {
	u32 size;
	u32 count;
	struct hk_cfi_entry_info entries[HK_CFI_MAX_SYMS];
};

#define HK_CFI_REPORT_INIT { .size = sizeof(struct hk_cfi_report) }

struct hk_cfi_cfg {
	u32 size;
	u32 flags;
	u32 targets_mask;
	const char *const *syms;
	const unsigned long *addrs;
	size_t custom_count;
	const struct hk_write *write;
	u32 *patched_out;
	u32 *failed_out;
};

#define HK_CFI_CFG_INIT { .size = sizeof(struct hk_cfi_cfg) }

int hk_cfi_inspect(struct hk_cfi_report *out);
int hk_cfi_patch(const struct hk_cfi_cfg *cfg);
int hk_cfi_restore(void);

#ifdef HK_NO_CFI
static inline void hk_cfi_exit(void) { }
static inline unsigned int hk_cfi_pending(void) { return 0; }
#else
void hk_cfi_exit(void);
unsigned int hk_cfi_pending(void);
#endif

#ifndef HK_NO_COMPAT
int hk_cfi_bypass(void);
#endif

#endif
