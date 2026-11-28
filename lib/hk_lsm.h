// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef LKMHOOK_HK_LSM_H
#define LKMHOOK_HK_LSM_H

#include <linux/lsm_hooks.h>
#include <linux/types.h>

#include "hk_patch.h"

struct hk_lsm_layout {
	unsigned long (*resolve)(const char *name);
	int (*type_by_name)(const char *name, u32 *id);
	int (*member_off)(u32 id, const char *member, u32 *bit_off,
			  u32 *bit_sz);
	u32 (*type_size)(u32 id);
};

struct hk_lsm_hook {
	const char *head_name;
	const char *target_name;
	size_t head_offset;
	size_t hook_offset;
	void *replacement;
	void *original;
	struct security_hook_list *entry;
	/* set when the hook went in through a static call, NULL for the list route */
	void *scall;
	bool inserted;	/* set when the entry is ours, insert route */
	/*
	 * synthetic security_hook_list node inserted when the target hlist_head
	 * is empty on the list route. the kernel struct layout varies across
	 * versions, so hook, head and lsm sit at runtime offsets inside raw
	 */
	union {
		struct hlist_node node;
		u8 raw[64];
	} ours;
	int offset;
	bool has_writer;
	struct hk_write writer;
};

struct hk_lsm_cfg {
	u32 size;
	u32 flags;
	const char *head_name;
	const char *target_name;
	unsigned long target_addr;
	void *replacement;
	int offset;
	bool insert;
	const struct hk_write *write;
};

#define HK_LSM_CFG_INIT { .size = sizeof(struct hk_lsm_cfg) }

/*
 * the head a hook belongs to is found at install time: by name when the consumer
 * offers a layout, and by the target it carries when it does not. nothing here
 * needs the shape of the object, so the catalogue entry only names the member
 */
#define HK_LSM_HOOK_INIT(member, target_symbol, replacement_fn, off)          \
	{                                                                      \
		.head_name = #member,                                          \
		.target_name = target_symbol,                                  \
		.replacement = (void *)(replacement_fn),                       \
		.offset = (off),                                               \
	}

int hk_lsm_init(const struct hk_lsm_layout *layout);
int hk_lsm_install(struct hk_lsm_hook *hook, const struct hk_lsm_cfg *cfg);
int hk_lsm_remove(struct hk_lsm_hook *hook);
int hk_lsm_hook(struct hk_lsm_hook *hook);
/* allocate empty static call slot without modifying existing hooks static call kernels only */
int hk_lsm_insert(struct hk_lsm_hook *hook);

#ifdef HK_NO_LSM
static inline void hk_lsm_exit(void) { }
static inline unsigned int hk_lsm_pending(void) { return 0; }
#else
void hk_lsm_exit(void);
unsigned int hk_lsm_pending(void);
#endif

#ifndef HK_NO_COMPAT
void hk_lsm_unhook(struct hk_lsm_hook *hook);
int hk_lsm_register(struct hk_lsm_hook *hook);
void hk_lsm_unregister(struct hk_lsm_hook *hook);
#endif

#endif
