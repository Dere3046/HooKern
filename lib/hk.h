// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef LKMHOOK_HK_H
#define LKMHOOK_HK_H

#include <linux/types.h>

enum hk_log_level {
	HK_LOG_ERR = 0,
	HK_LOG_WARN,
	HK_LOG_INFO,
};

struct hk_env {
	u32 size;
	u32 flags;
	unsigned long (*resolve)(const char *name);
	unsigned long (*resolve_next)(unsigned long addr);
	int (*write)(void *dst, const void *src, size_t len);
	void *(*alloc_exec)(size_t size, void *arg);
	void (*free_exec)(void *mem, size_t size, void *arg);
	void *alloc_arg;
	void (*log)(enum hk_log_level level, const char *msg, void *arg);
	void *log_arg;
	bool (*addr_valid)(unsigned long addr, void *arg);
	void *addr_arg;
};

#define HK_ENV_F_LM_DIRECT	(1U << 0)

#define HK_ENV_INIT { .size = sizeof(struct hk_env) }

static inline bool hk_ker_addr_ok(unsigned long v)
{
	return v >= 0xfff0000000000000UL;
}

bool hk_addr_valid(unsigned long v);
int hk_struct_in(void *dst, size_t dst_sz, const void *src, u32 src_sz,
		 u32 min_sz);

static inline bool hk_insn_addr_ok(unsigned long v)
{
	return hk_addr_valid(v) && !(v & 3);
}

static inline bool hk_slot_addr_ok(const void *p)
{
	unsigned long v = (unsigned long)p;

	return hk_addr_valid(v) && !(v & (sizeof(void *) - 1));
}

/*
 * a probe replaces the word it lands on with brk, and an entry that an indirect
 * branch reaches starts with a landing pad, so the breakpoint takes the pad away
 * and the caller traps before the probe runs. the pac prologue is a landing pad
 * too, and behind it the link register is signed, which is the other half of the
 * same problem. arm64 leaves arch_adjust_kprobe_addr weak, so the placement stays
 * with the caller: a handle that names one of these runs it once at install time,
 * and NULL keeps the plain address the kernel would have used
 */
typedef int (*hk_probe_adjust_fn)(unsigned long addr, void *arg,
				  unsigned long *out);

/* the kernel's own predicate from 6.6 on, spelled here because 5.10 has no macro */
static inline bool hk_insn_is_bti(u32 insn)
{
	return (insn & 0xFFFFFF3Fu) == 0xD503241Fu;
}

/* the hint words an entry can start with that an indirect branch may target:
 * the bti family and the two pac prologues, which act as the pad when the
 * compiler writes one instead of a bti. bti r only answers a return, and is
 * skipped with the rest because leaving a hint behind costs nothing */
static inline bool hk_insn_is_pad(u32 insn)
{
	return hk_insn_is_bti(insn) || insn == 0xD503233Fu ||
	       insn == 0xD503237Fu;
}

/*
 * behind a pac prologue the link register is signed, so a handler that parks the
 * pc or hands the call on has to strip it first or the cpu gets an address no
 * branch can take. the strip is a hint, a no op on a cpu without pac, and an
 * address that was never signed comes back unchanged
 */
static inline unsigned long hk_pac_strip(unsigned long v)
{
	register unsigned long lr asm("x30") = v;

	asm("hint #7" : "+r"(lr));
	return lr;
}

/* the kprobe preset: skip the pads and stop on the body word, which is before the
 * frame is set up, so a handler that returns early leaves nothing to unwind. an
 * entry without a pad lands as it came, and a run of four pads is refused */
int hk_kprobe_adjust_pad(unsigned long addr, void *arg, unsigned long *out);

int hk_env_init(const struct hk_env *env);
void hk_env_exit(void);
void hk_env_wait_exit(void);
unsigned int hk_env_pending(void);
u32 hk_env_flags(void);
unsigned long hk_resolve(const char *name);
unsigned long hk_resolve_next(unsigned long addr);
void hk_log(enum hk_log_level level, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));
#define HK_NEAR_ALLOC_RANGE	0x07f00000UL
#define HK_EXIT_BATCH_MAX	32
#define HK_PROBE_LABEL_LEN	48

void *hk_exec_alloc(size_t size);
void *hk_exec_alloc_near(size_t size, unsigned long target);
void hk_exec_free(void *mem, size_t size);

struct hk_exit_ops {
	struct list_head list;
	void (*exit)(void);
	unsigned int (*pending)(void);
};

void hk_exit_register(struct hk_exit_ops *ops);

/* __nocfi thunks bypass caller indirect cfi checks on runtime pointers */
unsigned long hk_nocfi_call0(unsigned long fn);
unsigned long hk_nocfi_call1(unsigned long fn, unsigned long a0);
unsigned long hk_nocfi_call2(unsigned long fn, unsigned long a0,
			     unsigned long a1);
unsigned long hk_nocfi_call3(unsigned long fn, unsigned long a0,
			     unsigned long a1, unsigned long a2);
unsigned long hk_nocfi_call4(unsigned long fn, unsigned long a0,
			     unsigned long a1, unsigned long a2,
			     unsigned long a3);
unsigned long hk_nocfi_call5(unsigned long fn, unsigned long a0,
			     unsigned long a1, unsigned long a2,
			     unsigned long a3, unsigned long a4);
unsigned long hk_nocfi_call6(unsigned long fn, unsigned long a0,
			     unsigned long a1, unsigned long a2,
			     unsigned long a3, unsigned long a4,
			     unsigned long a5);
unsigned long hk_nocfi_call7(unsigned long fn, unsigned long a0,
			     unsigned long a1, unsigned long a2,
			     unsigned long a3, unsigned long a4,
			     unsigned long a5, unsigned long a6);
unsigned long hk_nocfi_call8(unsigned long fn, unsigned long a0,
			     unsigned long a1, unsigned long a2,
			     unsigned long a3, unsigned long a4,
			     unsigned long a5, unsigned long a6,
			     unsigned long a7);

#define HK_CALL_ARG_N(_0, _1, _2, _3, _4, _5, _6, _7, _8, n, ...) n
#define HK_CALL_NARGS(...) \
	HK_CALL_ARG_N(0, ##__VA_ARGS__, 8, 7, 6, 5, 4, 3, 2, 1, 0)
#define HK_CALL_CAT2(a, b) a##b
#define HK_CALL_CAT(a, b) HK_CALL_CAT2(a, b)

#define HK_CALL_NOCFI_0(fn) \
	hk_nocfi_call0((unsigned long)(fn))
#define HK_CALL_NOCFI_1(fn, a0) \
	hk_nocfi_call1((unsigned long)(fn), (unsigned long)(a0))
#define HK_CALL_NOCFI_2(fn, a0, a1) \
	hk_nocfi_call2((unsigned long)(fn), (unsigned long)(a0), \
		       (unsigned long)(a1))
#define HK_CALL_NOCFI_3(fn, a0, a1, a2) \
	hk_nocfi_call3((unsigned long)(fn), (unsigned long)(a0), \
		       (unsigned long)(a1), (unsigned long)(a2))
#define HK_CALL_NOCFI_4(fn, a0, a1, a2, a3) \
	hk_nocfi_call4((unsigned long)(fn), (unsigned long)(a0), \
		       (unsigned long)(a1), (unsigned long)(a2), \
		       (unsigned long)(a3))
#define HK_CALL_NOCFI_5(fn, a0, a1, a2, a3, a4) \
	hk_nocfi_call5((unsigned long)(fn), (unsigned long)(a0), \
		       (unsigned long)(a1), (unsigned long)(a2), \
		       (unsigned long)(a3), (unsigned long)(a4))
#define HK_CALL_NOCFI_6(fn, a0, a1, a2, a3, a4, a5) \
	hk_nocfi_call6((unsigned long)(fn), (unsigned long)(a0), \
		       (unsigned long)(a1), (unsigned long)(a2), \
		       (unsigned long)(a3), (unsigned long)(a4), \
		       (unsigned long)(a5))
#define HK_CALL_NOCFI_7(fn, a0, a1, a2, a3, a4, a5, a6) \
	hk_nocfi_call7((unsigned long)(fn), (unsigned long)(a0), \
		       (unsigned long)(a1), (unsigned long)(a2), \
		       (unsigned long)(a3), (unsigned long)(a4), \
		       (unsigned long)(a5), (unsigned long)(a6))
#define HK_CALL_NOCFI_8(fn, a0, a1, a2, a3, a4, a5, a6, a7) \
	hk_nocfi_call8((unsigned long)(fn), (unsigned long)(a0), \
		       (unsigned long)(a1), (unsigned long)(a2), \
		       (unsigned long)(a3), (unsigned long)(a4), \
		       (unsigned long)(a5), (unsigned long)(a6), \
		       (unsigned long)(a7))

#define HK_CALL(fn, ...) \
	HK_CALL_CAT(HK_CALL_NOCFI_, HK_CALL_NARGS(__VA_ARGS__))( \
		fn, ##__VA_ARGS__)
#define HK_CALL_AS(type, fn, ...) \
	((type)HK_CALL(fn, ##__VA_ARGS__))
#define HK_CALL_VOID(fn, ...) \
	((void)HK_CALL(fn, ##__VA_ARGS__))
#define HK_CALL_NOCFI(fn, ...)		HK_CALL(fn, ##__VA_ARGS__)
#define HK_CALL_NOCFI_RET(type, fn, ...) HK_CALL_AS(type, fn, ##__VA_ARGS__)
#define HK_CALL_NOCFI_VOID(fn, ...)	HK_CALL_VOID(fn, ##__VA_ARGS__)

enum hk_notice {
	HK_NOTICE_FREE_BEFORE_DISABLE = 0,
	HK_NOTICE_RELO_TABLE,
};

typedef void (*hk_notify_fn)(enum hk_notice what, const char *detail);

/* called synchronously in process context without sleeping when refused */
void hk_notice_set(hk_notify_fn fn);
void hk_notice(enum hk_notice what, const char *detail);
void hk_wait_tasks_rcu(void);

#ifndef HK_NO_COMPAT
struct hk_cfg {
	unsigned long (*resolve)(const char *name);
	unsigned long (*resolve_next)(unsigned long addr);
	int (*write)(void *dst, const void *src, size_t len);
};

int hk_init(const struct hk_cfg *cfg);
void hk_exit(void);
void hk_exit_block(void);
#endif

#ifndef HK_NO_XREF
#include "hk_xref.h"
#endif

#endif
