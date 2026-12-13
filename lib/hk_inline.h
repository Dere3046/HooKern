// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef LKMHOOK_HK_INLINE_H
#define LKMHOOK_HK_INLINE_H

#include <linux/types.h>

#include "hk_insn.h"
#include "hk_patch.h"

#define HK_INLINE_ENTRY_MAX 5

/* bytes the detour overwrites at the entry, the exposure hk_inspect reports */
#define HK_INLINE_PATCH_LEN (HK_INLINE_ENTRY_MAX * 4)

/* pages whose BTI guarded attribute is cleared for a BR X17 continuation */
#define HK_INLINE_GUARD_MAX 8

struct hk_inline_guard {
	unsigned long page;
	unsigned long *ptep;	/* the entry itself, the value alone is not writable */
	unsigned long pte;	/* what the entry held before the bit was cleared */
	bool had_gp;
	bool active;
};

/* the decide stub saves the target registers in this order */
struct hk_inline_regs {
	unsigned long x[8];
	unsigned long x8;
	unsigned long lr;
	unsigned long sp;
};

/* the entry stub reads tramp, arg and decide from this context */
struct hk_inline_ctx {
	unsigned long tramp;
	void *arg;
	int (*decide)(struct hk_inline_regs *regs, void *arg);
};

/* how relocated branches and the window continuation resume target text */
enum hk_inline_ret_mode {
	HK_INLINE_RET_DEFAULT = 0,	/* same as HK_INLINE_RET_X17 */
	HK_INLINE_RET_X17,		/* ret x17 without modifying kernel ptes */
	HK_INLINE_BR_GUARD,		/* clear PTE_GP when non contiguous and use br x17 */
	HK_INLINE_BR_X17,		/* raw br x17 without modifying ptes */
};

struct hk_inline {
	const char *name;
	unsigned long addr;
	unsigned long orig;
	void *mem;
	size_t mem_size;
	u32 window;
	bool disabled;
	bool pending;
	bool use_br_x17;
	struct hk_inline_guard guard[HK_INLINE_GUARD_MAX];
	u32 guard_count;
	u8 saved[HK_INLINE_ENTRY_MAX * 4];
	struct hk_inline_ctx ctx;
	enum hk_inline_ret_mode ret_mode;	/* default when cfg ret_mode is zero */
	u32 flags;
	bool has_writer;
	struct hk_write writer;
};

#define HK_INLINE_F_ALLOW_PAC		(1U << 0)
#define HK_INLINE_F_NO_FOLLOW		(1U << 1)
#define HK_INLINE_F_HAS_KCFI		(1U << 2)
#define HK_INLINE_F_AUTO_KCFI		(1U << 3)
#define HK_INLINE_F_NOSAFE_ENTRY	(1U << 4)
#define HK_INLINE_F_NOSAFE_WRITE	(1U << 5)
#define HK_INLINE_F_NOSAFE		(HK_INLINE_F_NOSAFE_ENTRY | \
					 HK_INLINE_F_NOSAFE_WRITE | \
					 HK_INLINE_F_ALLOW_PAC)

struct hk_inline_cfg {
	u32 size;
	u32 flags;
	const char *sym;
	unsigned long addr;
	const char *wrapper_sym;
	unsigned long wrapper_addr;
	const char *stub_sym;
	unsigned long stub_addr;
	int (*decide)(struct hk_inline_regs *regs, void *arg);
	void *arg;
	void **orig_out;
	void (*on_orig)(unsigned long orig, void *arg);
	void *orig_arg;
	enum hk_inline_ret_mode ret_mode;
	const struct hk_write *write;
	u32 kcfi_id;
};

#define HK_INLINE_CFG_INIT { .size = sizeof(struct hk_inline_cfg) }

int hk_inline_prepare(struct hk_inline *h, const struct hk_inline_cfg *cfg);
int hk_inline_enable(struct hk_inline *h);
int hk_inline_install(struct hk_inline *h, const struct hk_inline_cfg *cfg);
int hk_inline_disable(struct hk_inline *h);
void hk_inline_free(struct hk_inline *h);
int hk_inline_remove(struct hk_inline *h);
int hk_relo_check(void);

#ifndef HK_NO_COMPAT
int hk_inline_hook(struct hk_inline *h, const char *sym,
		   const char *wrapper_sym);

struct hk_inline_ops {
	const char *sym;
	const char *wrapper_sym;
	const char *stub_sym;
	int (*decide)(struct hk_inline_regs *regs, void *arg);
	void *arg;
	enum hk_inline_ret_mode ret_mode;
};

int hk_inline_hook_ops(struct hk_inline *h, const struct hk_inline_ops *ops);
void hk_inline_unhook(struct hk_inline *h);
#endif

#ifdef HK_NO_INLINE
static inline void hk_inline_exit(void) { }
static inline unsigned int hk_inline_pending(void) { return 0; }
#else
void hk_inline_exit(void);
unsigned int hk_inline_pending(void);
#endif

enum hk_inline_state {
	HK_INLINE_UNRESOLVED = 0,	/* the symbol did not resolve */
	HK_INLINE_UNREADABLE,		/* the entry window could not be read */
	HK_INLINE_UNSUPPORTED,		/* the relocator refuses the window */
	HK_INLINE_HOOKED,		/* a branch stub sits in the window */
	HK_INLINE_PATCHSITE,		/* an ftrace patch site, the entry is live */
	HK_INLINE_BRANCHED,		/* a direct b in the entry, see target */
	HK_INLINE_PLAIN,		/* no known stub, relocator accepts */
	HK_INLINE_COLLISION,		/* a live hook owns part of the window */
};

struct hk_inline_probe {
	unsigned long addr;	/* resolver result, 0 when unresolved */
	unsigned long target;	/* entry a hook would patch, branch chain followed */
	u32 patch_len;		/* bytes the detour overwrites there, HK_INLINE_PATCH_LEN */
	enum hk_inline_state state;
	const char *reason;	/* static string, the caller never owns it */
	unsigned long collide_addr;	/* start of the window in the way, 0 when free */
};

struct hk_inline_plan {
	unsigned long addr;
	unsigned long target;
	unsigned long hops[8];
	u32 hop_count;
	u32 insns[HK_INLINE_ENTRY_MAX];
	u32 insn_count;
	u32 entry_flags;
	u32 pad_count;
	u32 relo_words;
	unsigned long collide_addr;
	enum hk_inline_state state;
	const char *reason;
};

#ifdef HK_NO_INLINE
static inline int hk_inline_analyze(const char *sym, unsigned long addr,
				    bool follow, bool check_collide,
				    struct hk_inline_plan *out)
{
	(void)sym;
	(void)addr;
	(void)follow;
	(void)check_collide;
	if (out) {
		out->state = HK_INLINE_UNSUPPORTED;
		out->reason = "inline disabled";
	}
	return -EOPNOTSUPP;
}
#else
int hk_inline_analyze(const char *sym, unsigned long addr, bool follow,
		      bool check_collide, struct hk_inline_plan *out);
#endif

#ifndef HK_NO_COMPAT
int hk_inline_probe(const char *sym, struct hk_inline_probe *out);
#endif
#endif
