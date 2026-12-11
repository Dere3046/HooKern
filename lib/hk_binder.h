// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef LKMHOOK_HK_BINDER_H
#define LKMHOOK_HK_BINDER_H

#include <linux/atomic.h>
#include <linux/list.h>
#include <linux/types.h>
#include <linux/wait.h>

#include "hk_hook.h"
#include "hk_patch.h"

#define HK_BINDER_MAX_PAYLOAD		256
#define HK_BINDER_IDLE_TIMEOUT_MS	1000

#define HK_BINDER_F_OPTIONAL_TX		(1U << 0)
#define HK_BINDER_F_CFI_BYPASS		(1U << 1)
#define HK_BINDER_F_ALLOW_PAC		(1U << 2)

struct hk_binder_transaction_event {
	unsigned int code;
	unsigned int flags;
	unsigned long data_size;
	unsigned long offsets_size;
	unsigned int target_handle;
	unsigned int sender_pid;
	unsigned int sender_euid;
	unsigned char payload[HK_BINDER_MAX_PAYLOAD];
	size_t payload_len;
	bool payload_truncated;
};

struct hk_binder_callbacks {
	void (*ioctl)(void *priv, void *filp, unsigned int cmd,
		      unsigned long arg);
	void (*copy_from_user)(void *priv, void *alloc, void *buffer,
			       unsigned long buffer_offset,
			       const void __user *from, size_t bytes);
	void (*transaction)(void *priv,
			    const struct hk_binder_transaction_event *ev);
	void *priv;
};

struct hk_binder_layout {
	u32 size;
	u32 struct_size;
	u32 code_off;
	u32 flags_off;
	u32 data_size_off;
	u32 offsets_size_off;
	u32 target_handle_off;
	u32 sender_pid_off;
	u32 sender_euid_off;
	u32 buffer_ptr_off;
	bool use_uapi_default;
};

#define HK_BINDER_LAYOUT_INIT { .size = sizeof(struct hk_binder_layout) }

struct hk_binder_cfg {
	u32 size;
	u32 flags;
	const char *ioctl_sym;
	unsigned long ioctl_addr;
	const char *copy_sym;
	unsigned long copy_addr;
	const char *tx_sym;
	unsigned long tx_addr;
	const struct hk_binder_callbacks *cb;
	const struct hk_binder_layout *layout;
	enum hk_hook_mode mode;
	const struct hk_write *write;
};

#define HK_BINDER_CFG_INIT { .size = sizeof(struct hk_binder_cfg) }

struct hk_binder {
	struct list_head list;
	bool tracked;
	bool inited;
	bool draining;
	bool has_tx;
	bool cfi_patched;
	u32 flags;
	struct hk_binder_callbacks cb;
	struct hk_binder_layout layout;
	struct hk_hook ioctl_hook;
	struct hk_hook copy_hook;
	struct hk_hook tx_hook;
	atomic_t active;
	wait_queue_head_t idle_wq;
};

int hk_binder_install(struct hk_binder *b, const struct hk_binder_cfg *cfg);
int hk_binder_remove(struct hk_binder *b);

#ifdef HK_NO_BINDER
static inline void hk_binder_exit(void) { }
static inline unsigned int hk_binder_pending(void) { return 0; }
#else
void hk_binder_exit(void);
unsigned int hk_binder_pending(void);
#endif

#ifndef HK_NO_COMPAT
int hk_binder_init(const struct hk_binder_callbacks *cb);
#endif

#endif
