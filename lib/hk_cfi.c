// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#include "hk.h"
#include "hk_cfi.h"
#include "hk_patch.h"

#define HK_CFI_RET 0xD65F03C0u
#define HK_CFI_MOV 0xD2800020u

struct hk_cfi_saved {
	const char *name;
	unsigned long addr;
	u32 orig[2];
	size_t len;
	bool active;
	bool has_writer;
	struct hk_write writer;
};

struct hk_cfi_builtin {
	u32 bit;
	const char *sym;
	bool mov_ret;
};

static const struct hk_cfi_builtin g_cfi_builtins[] = {
	{ HK_CFI_F_FAILURE_HANDLER, "cfi_failure_handler", false },
	{ HK_CFI_F_CHECK_FAIL, "__cfi_check_fail", false },
	{ HK_CFI_F_UBSAN_ABORT, "__ubsan_handle_cfi_check_fail_abort", false },
	{ HK_CFI_F_UBSAN_FAIL, "__ubsan_handle_cfi_check_fail", false },
	{ HK_CFI_F_SLOWPATH, "__cfi_slowpath", false },
	{ HK_CFI_F_SLOWPATH_DIAG, "__cfi_slowpath_diag", false },
	{ HK_CFI_F_SLOWPATH_UNDERSCORE, "_cfi_slowpath", false },
	{ HK_CFI_F_REPORT_FAIL, "report_cfi_failure", true },
};

static_assert(ARRAY_SIZE(g_cfi_builtins) <= HK_CFI_MAX_SYMS,
	      "cfi builtins exceed table");

static DEFINE_MUTEX(g_cfi_lock);
static struct hk_cfi_saved g_cfi_saved[HK_CFI_MAX_SYMS];
static u32 g_cfi_saved_count;
static bool g_cfi_exit_reg;

static struct hk_exit_ops g_cfi_exit_ops = {
	.exit = hk_cfi_exit,
	.pending = hk_cfi_pending,
};

static void hk_cfi_ensure_exit(void)
{
	if (g_cfi_exit_reg)
		return;
	g_cfi_exit_reg = true;
	hk_exit_register(&g_cfi_exit_ops);
}

static int hk_cfi_write_buf(void *dst, const void *src, size_t len,
			    const struct hk_write *w)
{
	if (w)
		return hk_write_run(dst, src, len, w);
	return hk_write_text(dst, src, len);
}

static struct hk_cfi_saved *hk_cfi_find(unsigned long addr)
{
	u32 i;

	for (i = 0; i < g_cfi_saved_count; i++) {
		if (g_cfi_saved[i].addr == addr)
			return &g_cfi_saved[i];
	}
	return NULL;
}

static int hk_cfi_patch_target(const char *what, unsigned long fn, bool mov_ret,
			       const struct hk_write *w)
{
	u32 patch[2];
	u32 cur[2];
	size_t len = mov_ret ? 8 : 4;
	struct hk_cfi_saved *slot;
	bool is_new = false;
	int ret;

	if (!fn || !hk_insn_addr_ok(fn))
		return -ENOENT;
	if (copy_from_kernel_nofault(cur, (const void *)fn, len))
		return -EFAULT;

	patch[0] = mov_ret ? HK_CFI_MOV : HK_CFI_RET;
	patch[1] = HK_CFI_RET;
	if (cur[0] == patch[0] && (!mov_ret || cur[1] == patch[1]))
		return 0;

	slot = hk_cfi_find(fn);
	if (!slot) {
		if (g_cfi_saved_count >= HK_CFI_MAX_SYMS) {
			return -ENOSPC;
		}
		slot = &g_cfi_saved[g_cfi_saved_count++];
		is_new = true;
	}
	if (!slot->active) {
		slot->name = what;
		slot->addr = fn;
		slot->orig[0] = cur[0];
		slot->orig[1] = mov_ret ? cur[1] : 0;
		slot->len = len;
		if (w) {
			slot->has_writer = true;
			slot->writer = *w;
		} else {
			slot->has_writer = false;
			memset(&slot->writer, 0, sizeof(slot->writer));
		}
	}

	ret = hk_cfi_write_buf((void *)fn, patch, len, w);
	if (ret) {
		if (is_new) {
			g_cfi_saved_count--;
			memset(slot, 0, sizeof(*slot));
		}
		hk_log(HK_LOG_WARN, "cfi patch %s failed %d\n",
		       what ? what : "addr", ret);
		return ret;
	}
	slot->active = true;
	hk_log(HK_LOG_INFO, "cfi patch %s @ 0x%lx\n", what ? what : "addr", fn);
	return 0;
}

int hk_cfi_inspect(struct hk_cfi_report *out)
{
	struct hk_cfi_report tmp;
	u32 out_sz;
	u32 i;

	if (!out)
		return -EINVAL;
	out_sz = out->size ? out->size : (u32)sizeof(*out);
	if (out_sz < sizeof(u32))
		return -EINVAL;

	memset(&tmp, 0, sizeof(tmp));
	tmp.size = min_t(u32, out_sz, sizeof(tmp));

	mutex_lock(&g_cfi_lock);
	for (i = 0; i < ARRAY_SIZE(g_cfi_builtins); i++) {
		struct hk_cfi_entry_info *e = &tmp.entries[tmp.count];
		unsigned long addr = hk_resolve(g_cfi_builtins[i].sym);

		e->sym = g_cfi_builtins[i].sym;
		e->addr = addr;
		if (addr && hk_insn_addr_ok(addr)) {
			e->resolved = true;
			if (!copy_from_kernel_nofault(e->insns,
						      (const void *)addr,
						      sizeof(e->insns))) {
				e->readable = true;
				if (g_cfi_builtins[i].mov_ret)
					e->patched = e->insns[0] == HK_CFI_MOV &&
						     e->insns[1] == HK_CFI_RET;
				else
					e->patched = e->insns[0] == HK_CFI_RET;
			}
		}
		tmp.count++;
	}
	mutex_unlock(&g_cfi_lock);

	memcpy(out, &tmp, tmp.size);
	return 0;
}

int hk_cfi_patch(const struct hk_cfi_cfg *cfg)
{
	struct hk_cfi_cfg in;
	u32 mask;
	u32 patched = 0;
	u32 failed = 0;
	int first_err = 0;
	size_t i;
	int ret;

	memset(&in, 0, sizeof(in));
	in.size = sizeof(in);
	if (cfg) {
		ret = hk_struct_in(&in, sizeof(in), cfg, cfg->size, sizeof(u32));
		if (ret)
			return ret;
	}
	if (in.custom_count && !in.syms && !in.addrs)
		return -EINVAL;

	mask = in.targets_mask ? in.targets_mask : HK_CFI_F_ALL;
	hk_cfi_ensure_exit();

	mutex_lock(&g_cfi_lock);
	for (i = 0; i < ARRAY_SIZE(g_cfi_builtins); i++) {
		unsigned long addr;

		if (!(mask & g_cfi_builtins[i].bit))
			continue;
		addr = hk_resolve(g_cfi_builtins[i].sym);
		if (!addr)
			continue;
		ret = hk_cfi_patch_target(g_cfi_builtins[i].sym, addr,
					  g_cfi_builtins[i].mov_ret, in.write);
		if (ret) {
			failed++;
			if (!first_err)
				first_err = ret;
		} else {
			patched++;
		}
	}

	for (i = 0; i < in.custom_count; i++) {
		const char *sym = in.syms ? in.syms[i] : NULL;
		unsigned long addr = in.addrs ? in.addrs[i] : 0;

		if (!addr && sym)
			addr = hk_resolve(sym);
		if (!addr) {
			failed++;
			if (!first_err)
				first_err = -ENOENT;
			continue;
		}
		ret = hk_cfi_patch_target(sym, addr, false, in.write);
		if (ret) {
			failed++;
			if (!first_err)
				first_err = ret;
		} else {
			patched++;
		}
	}
	mutex_unlock(&g_cfi_lock);

	if (in.patched_out)
		*in.patched_out = patched;
	if (in.failed_out)
		*in.failed_out = failed;
	return first_err;
}

int hk_cfi_restore(void)
{
	u32 i;
	int first_err = 0;

	mutex_lock(&g_cfi_lock);
	for (i = 0; i < g_cfi_saved_count; i++) {
		struct hk_cfi_saved *s = &g_cfi_saved[i];
		const struct hk_write *w;
		int ret;

		if (!s->active || !s->addr)
			continue;
		w = s->has_writer ? &s->writer : NULL;
		ret = hk_cfi_write_buf((void *)s->addr, s->orig, s->len, w);
		if (ret) {
			hk_log(HK_LOG_WARN, "cfi restore %s failed %d\n",
			       s->name ? s->name : "addr", ret);
			if (!first_err)
				first_err = ret;
			continue;
		}
		s->active = false;
	}
	if (!first_err)
		g_cfi_saved_count = 0;
	mutex_unlock(&g_cfi_lock);
	return first_err;
}

unsigned int hk_cfi_pending(void)
{
	u32 i;
	unsigned int count = 0;

	mutex_lock(&g_cfi_lock);
	for (i = 0; i < g_cfi_saved_count; i++) {
		if (g_cfi_saved[i].active)
			count++;
	}
	mutex_unlock(&g_cfi_lock);
	return count;
}

void hk_cfi_exit(void)
{
	(void)hk_cfi_restore();
}

#ifndef HK_NO_COMPAT
int hk_cfi_bypass(void)
{
	return hk_cfi_patch(NULL);
}
#endif
