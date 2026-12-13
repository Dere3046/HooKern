// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/list.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/rcupdate_trace.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#include "hk.h"
#include "hk_insn.h"
#include "hk_patch.h"
#include "hk_inline.h"

#define HK_TRAMP_SIZE 4096
#define HK_INS_LDR_X17 0x58000051
#define HK_INS_LDR_X17_P12 0x58000071
#define HK_INS_LDR_X16_P12 0x58000090
#define HK_INS_BR_X16 0xD61F0200
#define HK_INLINE_CTX_WORDS 10
#define HK_INLINE_CTX_BYTES (HK_INLINE_CTX_WORDS * 4)
#define HK_INLINE_CTX_ORIG (HK_INLINE_CTX_BYTES - 4)
#define HK_INLINE_WRAP_WORDS 7
#define HK_INLINE_WRAP_BYTES (HK_INLINE_WRAP_WORDS * 4)
#define HK_INLINE_WRAP_ORIG (HK_INLINE_WRAP_BYTES - 4)
#define HK_INS_B_X12 0x14000003
#define HK_INS_BR_X17 0xD61F0220
#define HK_INS_RET_X17 0xD65F0220
#define HK_INS_BLR_X17 0xD63F0220
#define HK_INS_NOP 0xD503201F
#define HK_INS_BTI_JC 0xD50324DF
#define HK_INS_BRK_ANY 0xD4200000
#define HK_INLINE_TRAMP_BUF 256
#define HK_INLINE_COMPACT_LEN 4
#define HK_INS_BRK_MASK 0xFFE00000
#define HK_INS_MOV_MASK 0x7F800000
#define HK_INS_MOVZ 0x52800000
#define HK_INS_MOVK 0x72800000
#define HK_INS_MOV_X9_LR 0xAA1E03E9

/* dry run sink for the probe, the tables allow 8 words per instruction */
#define HK_PROBE_SCRATCH 128

/* serializes every install and restore, see the note at the lock site */
static DEFINE_MUTEX(g_inline_lock);

/*
 * one node per live hook window, under g_inline_lock. the window belongs to the
 * install and is handed back by hk_inline_disable or hk_inline_free, so a second
 * hook can take the address once the first entry is restored. the hook pointer
 * is the name of the node, a symbol the caller keeps alive while it is hooked
 */
struct hk_inline_own {
	struct list_head list;
	struct hk_inline *hook;
	unsigned long start;
	u32 len;
};

static LIST_HEAD(g_inline_owned);

/*
 * an unload that could not finish. the trampoline is still reachable from the
 * entry, so it must not be freed, and rmmod must not be allowed to unmap it. the
 * node is the only thing the exit gate needs to retry
 */
struct hk_inline_pending {
	struct list_head list;
	struct hk_inline *hook;
};

static LIST_HEAD(g_inline_pending);

struct hk_inline_freeing {
	struct list_head list;
	struct hk_inline *hook;
};

static LIST_HEAD(g_inline_freeing);

static bool hk_inline_is_freeing_locked(const struct hk_inline *h)
{
	struct hk_inline_freeing *freeing;

	list_for_each_entry(freeing, &g_inline_freeing, list) {
		if (freeing->hook == h) {
			return true;
		}
	}
	return false;
}

static void hk_inline_pending_add_locked(struct hk_inline *h);

/* shared BTI page guards, protected by g_inline_lock */
struct hk_bti_page {
	struct list_head list;
	unsigned long page;
	unsigned long *ptep;
	unsigned long orig_pte;
	u32 refcnt;
};

static LIST_HEAD(g_bti_pages);

typedef enum {
	HK_INST_B = 1,
	HK_INST_BC,
	HK_INST_BL,
	HK_INST_ADR,
	HK_INST_ADRP,
	HK_INST_LDR_32,
	HK_INST_LDR_64,
	HK_INST_LDRSW,
	HK_INST_PRFM,
	HK_INST_LDR_SIMD_32,
	HK_INST_LDR_SIMD_64,
	HK_INST_LDR_SIMD_128,
	HK_INST_CBZ,
	HK_INST_CBNZ,
	HK_INST_TBZ,
	HK_INST_TBNZ,
	HK_INST_IGNORE,
} hk_inst_type_t;

static const u32 hk_masks[] = {
	0xFC000000, 0xFF000010, 0xFC000000, 0x9F000000, 0x9F000000,
	0xFF000000, 0xFF000000, 0xFF000000, 0xFF000000,
	0xFF000000, 0xFF000000, 0xFF000000,
	0x7F000000, 0x7F000000, 0x7F000000, 0x7F000000,
	0x00000000,
};

static const u32 hk_types[] = {
	0x14000000, 0x54000000, 0x94000000, 0x10000000, 0x90000000,
	0x18000000, 0x58000000, 0x98000000, 0xD8000000,
	0x1C000000, 0x5C000000, 0x9C000000,
	0x34000000, 0x35000000, 0x36000000, 0x37000000,
	0x00000000,
};

/*
 * words the relocation of one instruction emits. it has to match the emitters
 * below exactly, hk_relo_in_tramp walks these numbers to turn an address inside
 * the patched window into the address the same instruction has in the trampoline
 */
static const int hk_relo_len[] = {
	6, 8, 6, 4, 4,
	5, 5, 5, 7, 7, 7, 7,
	8, 8, 8, 8,
	2,
};

/*
 * the three tables are indexed by the same instruction class, and the compiler
 * can hold that: a class added to the enum without a mask, a type pattern and a
 * length is a build error and not a wrong trampoline at runtime
 */
static_assert(ARRAY_SIZE(hk_masks) == ARRAY_SIZE(hk_types),
	      "the class masks and the class patterns disagree");
static_assert(ARRAY_SIZE(hk_relo_len) == ARRAY_SIZE(hk_masks),
	      "the relocation lengths and the instruction classes disagree");

static __nocfi u32 hk_get_insn(const u8 *p)
{
	return le32_to_cpu(*(const u32 *)p);
}

static __nocfi long hk_sext(u64 v, int bits)
{
	if (bits < 64 && (v & (1ULL << (bits - 1))))
		v |= ~0ULL << bits;
	return (long)v;
}

static bool hk_can_branch_b(unsigned long from, unsigned long to)
{
	s64 diff = (s64)to - (s64)from;

	return !(from & 3) && !(to & 3) &&
	       diff >= HK_INSN_B_DISP_MIN && diff <= HK_INSN_B_DISP_MAX;
}

static u32 hk_enc_b(unsigned long from, unsigned long to)
{
	return HK_INSN_B_VAL |
	       ((u32)(((s64)to - (s64)from) >> 2) & HK_INSN_B_IMM_MASK);
}

static __nocfi bool hk_is_br(u32 insn)
{
	return hk_insn_is_br(insn);
}

static __nocfi bool hk_is_brk(u32 insn)
{
	return (insn & HK_INS_BRK_MASK) == HK_INS_BRK_ANY;
}

/* hint space includes the bti landing pads */
static __nocfi bool hk_is_pad(u32 insn)
{
	return (insn & HK_INSN_PAD_MASK) == HK_INS_NOP;
}

static bool hk_is_b(u32 insn)
{
	return (insn & hk_masks[0]) == hk_types[0];
}

static bool hk_is_hint(u32 insn)
{
	return (insn & HK_INSN_HINT_MASK) == HK_INS_NOP;
}

static u64 hk_decode_b_target(u32 insn, u64 pc)
{
	return pc + hk_sext(insn & HK_INSN_B_IMM_MASK, 26) * 4;
}

/* a resolver result can be stale and a b target is arithmetic, so neither the
 * probe nor the branch walk dereferences one directly */
static __nocfi int hk_read_code(unsigned long addr, void *dst, size_t len)
{
	return copy_from_kernel_nofault(dst, (const void *)addr, len);
}

static __nocfi int hk_fetch_insn(unsigned long addr, u32 *out)
{
	u8 raw[4];

	if (hk_read_code(addr, raw, sizeof(raw)))
		return -EFAULT;
	*out = hk_get_insn(raw);
	return 0;
}

/*
 * the entry a hook patches: a symbolic entry is often a thunk of b or of a hint
 * followed by b, and patching the thunk leaves the real body alone. the walk
 * reads through the nofault helper, a chain that cannot be read stops the walk
 * and every hook that lands on an unreadable target is refused later
 */
#define HK_INLINE_DEFAULT_HOPS	4
#define HK_INLINE_MAX_HOPS	16

static __nocfi int hk_resolve_branch_chain_log(unsigned long addr,
						 unsigned long *out,
						 unsigned int max_hops,
						 unsigned long *hops,
						 u32 *hop_count,
						 u32 hops_cap)
{
	unsigned long visited[HK_INLINE_MAX_HOPS];
	unsigned long next_addr;
	u32 insn;
	u32 next;
	u32 rec = 0;
	int depth;
	int i;

	if (!addr || !hk_addr_valid(addr) || (addr & 3))
		return -EINVAL;

	if (!max_hops)
		max_hops = HK_INLINE_DEFAULT_HOPS;
	if (max_hops > HK_INLINE_MAX_HOPS)
		max_hops = HK_INLINE_MAX_HOPS;

	for (depth = 0; depth < max_hops; depth++) {
		visited[depth] = addr;
		if (hops && rec < hops_cap)
			hops[rec++] = addr;

		if (hk_fetch_insn(addr, &insn))
			return -EFAULT;
		if (hk_is_b(insn)) {
			next_addr = hk_decode_b_target(insn, addr);
			if (next_addr == addr || !hk_addr_valid(next_addr) ||
			    (next_addr & 3))
				break;
			for (i = 0; i <= depth; i++) {
				if (visited[i] == next_addr)
					goto done;
			}
			addr = next_addr;
			continue;
		}
		if (!hk_is_hint(insn))
			break;
		if (hk_fetch_insn(addr + 4, &next))
			return -EFAULT;
		if (!hk_is_b(next))
			break;
		next_addr = hk_decode_b_target(next, addr + 4);
		if (next_addr == addr || !hk_addr_valid(next_addr) ||
		    (next_addr & 3))
			break;
		for (i = 0; i <= depth; i++) {
			if (visited[i] == next_addr)
				goto done;
		}
		addr = next_addr;
	}
done:
	*out = addr;
	if (hop_count)
		*hop_count = rec;
	return 0;
}

static __nocfi int hk_resolve_branch_chain(unsigned long addr,
					   unsigned long *out)
{
	return hk_resolve_branch_chain_log(addr, out, HK_INLINE_DEFAULT_HOPS,
					   NULL, NULL, 0);
}

struct hk_relo_ctx {
	u32 *dst;
	u32 count;
	const u8 *src;		/* entry window copy, NULL reads tramp_start */
	unsigned long inst_addr;
	unsigned long tramp_start;
	unsigned long tramp_end;
	unsigned long backup_start;
	struct hk_inline *hook;
	enum hk_inline_ret_mode ret_mode;
};

static __nocfi hk_inst_type_t hk_insn_type(u32 insn)
{
	int i;

	for (i = 0; i < (int)ARRAY_SIZE(hk_masks); i++)
		if ((insn & hk_masks[i]) == hk_types[i])
			return (hk_inst_type_t)(i + 1);
	return HK_INST_IGNORE;
}

/* the tables are 0 based, the instruction types are not */
static int hk_insn_index(u32 insn)
{
	return (int)hk_insn_type(insn) - 1;
}

static bool hk_in_tramp(const struct hk_relo_ctx *c, u64 addr)
{
	return addr >= c->tramp_start && addr < c->tramp_end;
}

/*
 * an operand that points back into the window has to point at the copy of that
 * instruction in the trampoline after relocation, and the copy sits at the sum
 * of the lengths of everything emitted before it
 */
static u64 hk_relo_in_tramp(const struct hk_relo_ctx *c, u64 addr)
{
	const u8 *src = c->src ? c->src : (const u8 *)c->tramp_start;
	u64 fix = c->backup_start;
	u32 idx;
	u32 inst;
	u32 j;

	if (!hk_in_tramp(c, addr))
		return addr;
	idx = (addr - c->tramp_start) / 4;
	if (idx >= HK_INLINE_ENTRY_MAX)
		return addr;
	for (j = 0; j < idx; j++) {
		inst = hk_get_insn(src + j * 4);
		fix += hk_relo_len[hk_insn_index(inst)] * 4;
	}
	return fix;
}

static void hk_tramp_emit_u64(u32 *dst, u32 *pos, u64 val)
{
	dst[(*pos)++] = (u32)(val & 0xFFFFFFFFu);
	dst[(*pos)++] = (u32)(val >> 32);
}

static void hk_relo_emit_u64(struct hk_relo_ctx *c, u64 val)
{
	hk_tramp_emit_u64(c->dst, &c->count, val);
}

/*
 * ldr x17 #8 b #12 lo hi br x17 or ret x17 nop
 * ret x17 resets BTYPE so no landing pad or pte edit is needed
 */
static __nocfi int hk_relo_stub(struct hk_relo_ctx *c, u64 addr, bool wrap)
{
	c->dst[c->count++] = HK_INS_LDR_X17;
	c->dst[c->count++] = HK_INS_B_X12;
	hk_relo_emit_u64(c, addr);
	c->dst[c->count++] = wrap ? HK_INS_BR_X17 : HK_INS_RET_X17;
	c->dst[c->count++] = HK_INS_NOP;
	return 0;
}

static int hk_bti_guard_track(struct hk_inline *h, unsigned long addr);

static bool hk_relo_use_br(struct hk_inline *h, enum hk_inline_ret_mode mode,
			   unsigned long addr)
{
	if (mode == HK_INLINE_BR_X17)
		return true;
	if (mode == HK_INLINE_BR_GUARD && h)
		return hk_bti_guard_track(h, addr) == 0;
	return false;
}

static __nocfi int hk_relo_branch(struct hk_relo_ctx *c, u64 addr)
{
	return hk_relo_stub(c, addr,
			    hk_relo_use_br(c->hook, c->ret_mode, addr));
}

static __nocfi int hk_relo_b(struct hk_relo_ctx *c, u32 insn,
			     hk_inst_type_t type)
{
	u64 disp;
	u64 addr;

	if (type == HK_INST_BC) {
		disp = (u64)hk_sext((insn >> 5) & 0x7FFFF, 19) * 4;
	} else {
		disp = (u64)hk_sext(insn & HK_INSN_B_IMM_MASK, 26) * 4;
	}
	addr = c->inst_addr + disp;
	addr = hk_relo_in_tramp(c, addr);

	/*
	 * a conditional branch has to keep its own two instruction test and land
	 * on the stub that follows it, so it is rewritten to skip four words
	 * instead of three
	 */
	if (type == HK_INST_BC) {
		c->dst[c->count++] = (insn & 0xFF00001F) | 0x40;
		c->dst[c->count++] = 0x14000006;
	}
	return hk_relo_branch(c, addr);
}

/*
 * the immediate an adr or adrp carries, split across two fields: the high one has
 * to be shifted into place before the low one joins it
 */
static __nocfi long hk_adr_imm(u32 insn)
{
	return hk_sext((((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 0x3), 21);
}

static __nocfi int hk_relo_bl(struct hk_relo_ctx *c, u32 insn)
{
	u64 addr = c->inst_addr + hk_sext(insn & HK_INSN_B_IMM_MASK, 26) * 4;

	addr = hk_relo_in_tramp(c, addr);
	/*
	 * the call returns to the word after blr, so a branch has to sit there and
	 * carry it over the literal, or the return lands inside it
	 */
	c->dst[c->count++] = HK_INS_LDR_X17_P12;
	c->dst[c->count++] = HK_INS_BLR_X17;
	c->dst[c->count++] = HK_INS_B_X12;
	hk_relo_emit_u64(c, addr);
	c->dst[c->count++] = HK_INS_NOP;
	return 0;
}

static __nocfi int hk_relo_adr(struct hk_relo_ctx *c, u32 insn,
			       hk_inst_type_t type)
{
	u32 xd = insn & 0x1F;
	u64 addr;

	if (type == HK_INST_ADR) {
		addr = c->inst_addr + hk_adr_imm(insn);
		if (hk_in_tramp(c, addr)) {
			return -EOPNOTSUPP;
		}
	} else {
		/* adrp names a page, not the overwritten instruction */
		addr = (c->inst_addr & ~HK_ADRP_PAGE_MASK) +
		       (u64)(hk_adr_imm(insn) * HK_ADRP_PAGE_SIZE);
	}
	c->dst[c->count++] = 0x58000040 | xd;
	c->dst[c->count++] = HK_INS_B_X12;
	hk_relo_emit_u64(c, addr);
	return 0;
}

static __nocfi int hk_relo_ldr(struct hk_relo_ctx *c, u32 insn,
			       hk_inst_type_t type)
{
	u32 rt = insn & 0x1F;
	u64 addr = c->inst_addr + hk_sext((insn >> 5) & 0x7FFFF, 19) * 4;
	u32 op;

	if (hk_in_tramp(c, addr) && type != HK_INST_PRFM) {
		return -EOPNOTSUPP;
	}
	addr = hk_relo_in_tramp(c, addr);

	if (type == HK_INST_LDR_32 || type == HK_INST_LDR_64 ||
	    type == HK_INST_LDRSW) {
		if (type == HK_INST_LDR_32) {
			op = 0xB9400000;
		} else if (type == HK_INST_LDR_64) {
			op = 0xF9400000;
		} else {
			op = 0xB9800000;
		}
		if (rt == HK_REG_XZR) {
			c->dst[c->count++] = HK_INS_NOP;
			c->dst[c->count++] = HK_INS_NOP;
		} else {
			c->dst[c->count++] = 0x58000060 | rt;
			c->dst[c->count++] = op | rt | (rt << 5);
		}
		c->dst[c->count++] = HK_INS_B_X12;
		hk_relo_emit_u64(c, addr);
	} else {
		/*
		 * the simd and prefetch literals are read into a register the
		 * original instruction does not name, so x16 and x17 are saved
		 * around the load and restored after it
		 */
		if (type == HK_INST_PRFM) {
			op = 0xF9800220;
		} else if (type == HK_INST_LDR_SIMD_32) {
			op = 0xBD400220;
		} else if (type == HK_INST_LDR_SIMD_64) {
			op = 0xFD400220;
		} else {
			op = 0x3DC00220;
		}
		c->dst[c->count++] = 0xA9BF47F0;
		c->dst[c->count++] = 0x58000091;
		c->dst[c->count++] = op | rt;
		c->dst[c->count++] = 0xA8C147F0;
		c->dst[c->count++] = HK_INS_B_X12;
		hk_relo_emit_u64(c, addr);
	}
	return 0;
}

static __nocfi int hk_relo_cb(struct hk_relo_ctx *c, u32 insn)
{
	u64 addr = c->inst_addr + hk_sext((insn >> 5) & 0x7FFFF, 19) * 4;

	addr = hk_relo_in_tramp(c, addr);
	c->dst[c->count++] = (insn & 0xFF00001F) | 0x40;
	c->dst[c->count++] = 0x14000006;
	return hk_relo_branch(c, addr);
}

static __nocfi int hk_relo_tb(struct hk_relo_ctx *c, u32 insn)
{
	u64 addr = c->inst_addr + hk_sext((insn >> 5) & 0x3FFF, 14) * 4;

	addr = hk_relo_in_tramp(c, addr);
	c->dst[c->count++] = (insn & 0xFFF8001F) | 0x40;
	c->dst[c->count++] = 0x14000006;
	return hk_relo_branch(c, addr);
}

static __nocfi int hk_relo_inst(struct hk_relo_ctx *c, u32 insn)
{
	int ret;

	switch (hk_insn_type(insn)) {
	case HK_INST_B:
	case HK_INST_BC:
		ret = hk_relo_b(c, insn, hk_insn_type(insn));
		break;
	case HK_INST_BL:
		ret = hk_relo_bl(c, insn);
		break;
	case HK_INST_ADR:
	case HK_INST_ADRP:
		ret = hk_relo_adr(c, insn, hk_insn_type(insn));
		break;
	case HK_INST_LDR_32:
	case HK_INST_LDR_64:
	case HK_INST_LDRSW:
	case HK_INST_PRFM:
	case HK_INST_LDR_SIMD_32:
	case HK_INST_LDR_SIMD_64:
	case HK_INST_LDR_SIMD_128:
		ret = hk_relo_ldr(c, insn, hk_insn_type(insn));
		break;
	case HK_INST_CBZ:
	case HK_INST_CBNZ:
		ret = hk_relo_cb(c, insn);
		break;
	case HK_INST_TBZ:
	case HK_INST_TBNZ:
		ret = hk_relo_tb(c, insn);
		break;
	default:
		c->dst[c->count++] = insn;
		c->dst[c->count++] = HK_INS_NOP;
		ret = 0;
		break;
	}
	return ret;
}

/* one class, one swing at the emitters: the api note is in the header */
int hk_relo_check(void)
{
	u32 dst[HK_INLINE_ENTRY_MAX * 8];
	u32 window[HK_INLINE_ENTRY_MAX];
	unsigned long base = (unsigned long)&hk_relo_check;
	struct hk_relo_ctx c;
	char detail[64];
	u32 i;
	u32 j;
	int ret;

	for (i = 0; i < ARRAY_SIZE(hk_relo_len); i++) {
		if (hk_insn_index(hk_types[i]) != (int)i) {
			scnprintf(detail, sizeof(detail),
				  "class %u matches class %d first", i,
				  hk_insn_index(hk_types[i]));
			hk_notice(HK_NOTICE_RELO_TABLE, detail);
			return -EIO;
		}
		memset(&c, 0, sizeof(c));
		memset(window, 0, sizeof(window));
		window[0] = hk_types[i];
		for (j = 1; j < HK_INLINE_ENTRY_MAX; j++)
			window[j] = HK_INS_NOP;
		c.dst = dst;
		c.src = (const u8 *)window;
		c.inst_addr = base;
		c.tramp_start = base + 0x1000;
		c.tramp_end = base + 0x1000 + HK_INLINE_PATCH_LEN;
		c.backup_start = base + 0x2000;
		memset(dst, 0, sizeof(dst));
		ret = hk_relo_inst(&c, window[0]);
		if (ret)
			return ret;
		if (c.count != (u32)hk_relo_len[i]) {
			scnprintf(detail, sizeof(detail),
				  "class %u emitted %u words, the table says %d",
				  i, c.count, hk_relo_len[i]);
			hk_notice(HK_NOTICE_RELO_TABLE, detail);
			return -EIO;
		}
	}
	return 0;
}

static __nocfi int hk_read_addr(const char *sym, bool follow,
				unsigned long *out)
{
	unsigned long addr;
	int ret;

	addr = hk_resolve(sym);
	if (!addr)
		return -ENOENT;
	if (follow) {
		ret = hk_resolve_branch_chain(addr, &addr);
		if (ret)
			return ret;
	}
	if (!hk_insn_addr_ok(addr))
		return -EINVAL;
	*out = addr;
	return 0;
}

static const struct hk_inline_own *hk_inline_overlap(unsigned long start,
						     u32 len)
{
	const struct hk_inline_own *ent;
	unsigned long end = start + len;

	list_for_each_entry(ent, &g_inline_owned, list) {
		if (start < ent->start + ent->len && ent->start < end)
			return ent;
	}
	return NULL;
}

static void hk_inline_report(const char *what, const char *sym,
			     unsigned long start, u32 len,
			     const struct hk_inline_own *other)
{
	hk_log(HK_LOG_WARN,
	       "%s %s window 0x%lx+%u collides with %s 0x%lx+%u\n",
	       what, sym ? sym : "?", start, len,
	       other->hook->name ? other->hook->name : "?",
	       other->start, other->len);
}

static int hk_engine_write_by(const struct hk_inline *h, void *dst,
			      const void *src, size_t len)
{
	if (h && h->has_writer)
		return hk_write_run(dst, src, len, &h->writer);
	if (!hk_patch_kernel_primitive_ok((unsigned long)dst))
		return hk_write_fixmap(dst, src, len);
	return hk_write_text(dst, src, len);
}

/* ownership helpers below require g_inline_lock */
static const struct hk_inline_own *hk_inline_owner(const struct hk_inline *h)
{
	const struct hk_inline_own *ent;

	list_for_each_entry(ent, &g_inline_owned, list) {
		if (ent->hook == h)
			return ent;
	}
	return NULL;
}

static int hk_inline_own(struct hk_inline *h, const char *sym,
			 unsigned long start, u32 len)
{
	const struct hk_inline_own *other;
	struct hk_inline_own *own;

	if (hk_inline_owner(h)) {
		hk_log(HK_LOG_WARN, "inline %s already installed\n",
		       sym ? sym : "?");
		return -EBUSY;
	}
	other = hk_inline_overlap(start, len);
	if (other) {
		hk_inline_report("inline", sym, start, len, other);
		return -EBUSY;
	}

	own = kzalloc(sizeof(*own), GFP_KERNEL);
	if (!own)
		return -ENOMEM;
	own->hook = h;
	own->start = start;
	own->len = len;
	list_add(&own->list, &g_inline_owned);
	return 0;
}

static void hk_inline_release_locked(const struct hk_inline *h)
{
	struct hk_inline_own *ent;

	list_for_each_entry(ent, &g_inline_owned, list) {
		if (ent->hook != h)
			continue;
		list_del(&ent->list);
		kfree(ent);
		return;
	}
}

static int hk_inline_collide(const char *sym, unsigned long start, u32 len,
			     unsigned long *out)
{
	const struct hk_inline_own *other;

	mutex_lock(&g_inline_lock);
	other = hk_inline_overlap(start, len);
	if (!other) {
		mutex_unlock(&g_inline_lock);
		return 0;
	}
	*out = other->start;
	hk_inline_report("probe", sym, start, len, other);
	mutex_unlock(&g_inline_lock);
	return -EBUSY;
}

static unsigned long *hk_pte_of(unsigned long addr)
{
	static struct mm_struct *cached_init_mm;
	struct mm_struct *mm;
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *ptep;

	if (!hk_ker_addr_ok(addr))
		return NULL;
	mm = READ_ONCE(cached_init_mm);
	if (!mm) {
		mm = (struct mm_struct *)hk_resolve("init_mm");
		if (!mm || !hk_ker_addr_ok((unsigned long)mm))
			return NULL;
		WRITE_ONCE(cached_init_mm, mm);
	}
	pgd = pgd_offset(mm, addr);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return NULL;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return NULL;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud))
		return NULL;
	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd) || pmd_bad(*pmd))
		return NULL;
	ptep = pte_offset_kernel(pmd, addr);
	if (!pte_present(READ_ONCE(*ptep)))
		return NULL;
	return (unsigned long *)ptep;
}

/*
 * an entry shorter than the window: a ret, a br or an unconditional branch ends the
 * function, so the instructions after it belong to whatever the linker put next.
 * copying those into a trampoline and jumping back into the middle of them is what
 * a short function cannot survive, so the window is judged before anything is
 * written and the caller is told to take the breakpoint route instead
 */
static int hk_inline_short(const u32 *win, unsigned int words)
{
	unsigned int i;

	for (i = 0; i < words; i++) {
		if ((hk_insn_is_ret(win[i]) || hk_insn_is_br(win[i]) ||
		     hk_insn_is_b(win[i])) && i + 1 < words) {
			return -EOPNOTSUPP;
		}
	}
	return 0;
}

static void hk_bti_flush_page(unsigned long page)
{
	__flush_tlb_kernel_pgtable(page);
	dsb(ish);
	isb();
}

static int hk_bti_guard_track(struct hk_inline *h, unsigned long addr)
{
	struct hk_inline_guard *guard;
	struct hk_bti_page *bp;
	unsigned long page = addr & PAGE_MASK;
	unsigned long *ptep;
	unsigned long pte;
	u32 i;

	for (i = 0; i < h->guard_count; i++) {
		if (h->guard[i].page == page) {
			return 0;
		}
	}
	if (h->guard_count >= HK_INLINE_GUARD_MAX) {
		return -ENOSPC;
	}
	list_for_each_entry(bp, &g_bti_pages, list) {
		if (bp->page != page) {
			continue;
		}
		bp->refcnt++;
		goto record;
	}
	ptep = hk_pte_of(page);
	if (!ptep) {
		return -EFAULT;
	}
	pte = READ_ONCE(*ptep);
	if (!(pte & PTE_GP)) {
		return 0;
	}
	/* live contiguous mappings cannot drop GP on a single 4KB entry safely */
	if (pte & PTE_CONT) {
		return -EOPNOTSUPP;
	}
	bp = kzalloc(sizeof(*bp), GFP_KERNEL);
	if (!bp) {
		return -ENOMEM;
	}
	bp->page = page;
	bp->ptep = ptep;
	bp->orig_pte = pte;
	bp->refcnt = 1;
	/*
	 * the guarded bit is part of the translation, so the entry alone is not
	 * enough: without the invalidation a cpu keeps the old translation and the
	 * branch back into the middle of the function still trips BTI
	 */
	WRITE_ONCE(*ptep, pte & ~PTE_GP);
	hk_bti_flush_page(page);
	if (READ_ONCE(*ptep) & PTE_GP) {
		/* the bit cannot be taken away here, so the hook must not be set up */
		WRITE_ONCE(*ptep, pte);
		hk_bti_flush_page(page);
		kfree(bp);
		return -EFAULT;
	}
	list_add(&bp->list, &g_bti_pages);
record:
	guard = &h->guard[h->guard_count++];
	guard->page = page;
	guard->ptep = bp->ptep;
	guard->pte = bp->orig_pte;
	guard->had_gp = true;
	guard->active = true;
	return 0;
}

static void hk_bti_guard_restore_locked(struct hk_inline_guard *guards, u32 count)
{
	struct hk_bti_page *bp;
	u32 i;

	for (i = 0; i < count; i++) {
		if (!guards[i].active) {
			continue;
		}
		list_for_each_entry(bp, &g_bti_pages, list) {
			if (bp->page != guards[i].page) {
				continue;
			}
			if (!--bp->refcnt) {
				WRITE_ONCE(*bp->ptep, bp->orig_pte);
				hk_bti_flush_page(bp->page);
				list_del(&bp->list);
				kfree(bp);
			}
			break;
		}
		guards[i].active = false;
	}
}

static void hk_inline_clear_fields(struct hk_inline *h)
{
	h->name = NULL;
	h->addr = 0;
	h->orig = 0;
	h->mem = NULL;
	h->mem_size = 0;
	h->window = 0;
	h->disabled = false;
	h->pending = false;
	h->use_br_x17 = false;
	memset(h->guard, 0, sizeof(h->guard));
	h->guard_count = 0;
	memset(h->saved, 0, sizeof(h->saved));
	memset(&h->ctx, 0, sizeof(h->ctx));
	h->flags = 0;
	h->has_writer = false;
	memset(&h->writer, 0, sizeof(h->writer));
}

static __nocfi u32 hk_stub_rn(u32 insn);
static __nocfi u32 hk_stub_rd(u32 insn);

static void hk_inline_save_insn(struct hk_inline *h, unsigned int index,
				u32 insn)
{
	unsigned int i;

	for (i = 0; i < 4; i++) {
		h->saved[index * 4 + i] = (insn >> (i * 8)) & 0xFF;
	}
}

static bool hk_inline_stub_term(u32 insn, u32 rd)
{
	return hk_is_brk(insn) ||
	       ((hk_is_br(insn) ||
		 (insn & HK_INSN_RET_MASK) == HK_INSN_RET_VAL) &&
		hk_stub_rn(insn) == rd);
}

static bool hk_inline_br_stub(const u32 *win, unsigned int count)
{
	unsigned int first = hk_is_pad(win[0]);
	unsigned int i;
	u32 rd;

	if (first >= count) {
		return false;
	}
	if (hk_is_br(win[first]) || hk_is_brk(win[first])) {
		return true;
	}
	if (first + 1 >= count) {
		return false;
	}
	if (hk_insn_type(win[first]) == HK_INST_LDR_64) {
		rd = hk_stub_rd(win[first]);
		if (hk_inline_stub_term(win[first + 1], rd)) {
			return true;
		}
	}
	if ((win[first] & HK_INS_MOV_MASK) != HK_INS_MOVZ) {
		return false;
	}
	rd = hk_stub_rd(win[first]);
	for (i = first + 1; i < count; i++) {
		if (hk_inline_stub_term(win[i], rd)) {
			return true;
		}
		if ((win[i] & HK_INS_MOV_MASK) != HK_INS_MOVK ||
		    hk_stub_rd(win[i]) != rd) {
			break;
		}
	}
	return false;
}

static int hk_inline_write_tramp(const struct hk_inline *h, void *dst,
				 const void *src, size_t len)
{
	if (!h->has_writer && hk_va_writable((unsigned long)dst)) {
		return hk_write_direct(dst, src, len);
	}
	return hk_engine_write_by(h, dst, src, len);
}

static u32 hk_inline_emit_entry(u32 *tramp, struct hk_inline *h,
				unsigned long mem, unsigned long target,
				u32 kcfi_id, const struct hk_inline_ctx *in,
				bool need_xpac, bool allow_b, u32 pad_pac,
				u32 *orig_off_out)
{
	unsigned long cont_pc;
	u32 pos = 0;

	tramp[pos++] = HK_INS_BTI_JC;
	if (need_xpac) {
		tramp[pos++] = HK_INSN_XPACLRI;
	}
	if (in) {
		tramp[pos++] = HK_INS_LDR_X17_P12;
		tramp[pos++] = HK_INS_LDR_X16_P12;
		tramp[pos++] = HK_INS_BR_X16;
		hk_tramp_emit_u64(tramp, &pos, (unsigned long)&h->ctx);
		hk_tramp_emit_u64(tramp, &pos, target);
	} else {
		cont_pc = mem + pos * 4;
		if (allow_b && hk_can_branch_b(cont_pc, target)) {
			tramp[pos++] = hk_enc_b(cont_pc, target);
		} else {
			tramp[pos++] = HK_INS_LDR_X17;
			tramp[pos++] = HK_INS_RET_X17;
			hk_tramp_emit_u64(tramp, &pos, target);
		}
	}
	tramp[pos++] = kcfi_id ? kcfi_id : HK_INS_NOP;
	*orig_off_out = pos * 4;
	tramp[pos++] = HK_INS_BTI_JC;
	if (pad_pac) {
		tramp[pos++] = pad_pac;
	}
	return pos;
}

static bool hk_inline_select_compact(u32 w0, u32 w1, bool have_w1,
				     unsigned long addr,
				     unsigned long *patch_addr, u32 *patch_insn,
				     bool *need_xpac, u32 *pad_pac)
{
	*need_xpac = false;
	*pad_pac = 0;

	if (hk_insn_is_bti(w0) && have_w1 &&
	    (w1 == HK_INSN_PACIASP || w1 == HK_INSN_PACIBSP)) {
		*patch_addr = addr + 4;
		*patch_insn = w1;
		return true;
	}
	if (hk_insn_is_bti(w0) && have_w1 &&
	    !hk_insn_is_pad(w1) && !hk_is_brk(w1) && !hk_is_br(w1)) {
		*patch_addr = addr + 4;
		*patch_insn = w1;
		return true;
	}
	if ((w0 == HK_INSN_PACIASP || w0 == HK_INSN_PACIBSP) &&
	    have_w1 && !hk_insn_is_pad(w1) && !hk_is_brk(w1) &&
	    !hk_is_br(w1) && hk_insn_type(w1) != HK_INST_BL) {
		*patch_addr = addr + 4;
		*patch_insn = w1;
		*need_xpac = true;
		*pad_pac = w0;
		return true;
	}
	if (!hk_insn_is_pad(w0) && !hk_is_brk(w0) && !hk_is_br(w0)) {
		*patch_addr = addr;
		*patch_insn = w0;
		return true;
	}
	return false;
}

static __nocfi int hk_inline_stage_compact(struct hk_inline *h,
					   const char *label,
					   unsigned long addr,
					   unsigned long patch_addr,
					   u32 patch_insn, u32 pad_pac,
					   bool need_xpac, unsigned long target,
					   u32 kcfi_id,
					   enum hk_inline_ret_mode ret_mode,
					   const struct hk_inline_ctx *in,
					   u32 *tramp, bool *owned)
{
	struct hk_relo_ctx ctx;
	unsigned long mem = (unsigned long)h->mem;
	unsigned long cont_pc;
	u32 orig_off;
	u32 pos;
	int ret;

	ret = hk_inline_own(h, label, patch_addr, HK_INLINE_COMPACT_LEN);
	if (ret) {
		return ret;
	}
	*owned = true;
	if (patch_addr != addr) {
		memmove(h->saved, h->saved + HK_INLINE_COMPACT_LEN,
			HK_INLINE_PATCH_LEN - HK_INLINE_COMPACT_LEN);
	}
	hk_inline_save_insn(h, 0, patch_insn);
	h->addr = patch_addr;
	h->window = HK_INLINE_COMPACT_LEN;

	pos = hk_inline_emit_entry(tramp, h, mem, target, kcfi_id, in,
				   need_xpac, true, pad_pac, &orig_off);
	memset(&ctx, 0, sizeof(ctx));
	ctx.dst = tramp + pos;
	ctx.src = h->saved;
	ctx.inst_addr = patch_addr;
	ctx.tramp_start = patch_addr;
	ctx.tramp_end = patch_addr + HK_INLINE_COMPACT_LEN;
	ctx.backup_start = mem + pos * 4;
	ctx.hook = h;
	ctx.ret_mode = ret_mode;
	ret = hk_relo_inst(&ctx, patch_insn);
	if (ret) {
		hk_log(HK_LOG_WARN,
		       "inline relo %s compact insn refused %d\n",
		       label, ret);
		hk_bti_guard_restore_locked(h->guard, h->guard_count);
		h->guard_count = 0;
		hk_inline_release_locked(h);
		*owned = false;
		h->addr = 0;
		h->orig = 0;
		h->window = 0;
		return 1;
	}
	cont_pc = mem + (pos + ctx.count) * 4;
	if (hk_can_branch_b(cont_pc, patch_addr + HK_INLINE_COMPACT_LEN)) {
		ctx.dst[ctx.count++] = hk_enc_b(cont_pc,
						patch_addr +
						HK_INLINE_COMPACT_LEN);
	} else {
		h->use_br_x17 = hk_relo_use_br(h, ret_mode,
					       patch_addr +
					       HK_INLINE_COMPACT_LEN);
		ret = hk_relo_stub(&ctx, patch_addr + HK_INLINE_COMPACT_LEN,
				   h->use_br_x17);
		if (ret) {
			return ret;
		}
	}
	h->orig = mem + orig_off;
	if (in) {
		h->ctx.tramp = h->orig;
	}
	ret = hk_inline_write_tramp(h, (void *)mem, tramp,
				    (pos + ctx.count) * 4);
	if (ret) {
		return ret;
	}
	h->disabled = true;
	/* publish the completed trampoline */
	smp_wmb();
	return 0;
}

static __nocfi int hk_inline_stage_window(struct hk_inline *h,
					  const char *label,
					  unsigned long addr,
					  const u32 *saved,
					  unsigned long target, u32 kcfi_id,
					  enum hk_inline_ret_mode ret_mode,
					  const struct hk_inline_ctx *in,
					  u32 *tramp, bool *owned)
{
	struct hk_relo_ctx ctx;
	unsigned long mem;
	u32 orig_off;
	u32 pos;
	u32 i;
	int ret;

	for (i = 0; i < HK_INLINE_ENTRY_MAX; i++) {
		hk_inline_save_insn(h, i, saved[i]);
	}
	ret = hk_inline_own(h, label, addr, HK_INLINE_PATCH_LEN);
	if (ret) {
		return ret;
	}
	*owned = true;
	h->addr = addr;
	h->window = HK_INLINE_PATCH_LEN;
	if (!h->mem) {
		mem = (unsigned long)hk_exec_alloc_near(HK_TRAMP_SIZE, addr);
		if (!mem) {
			hk_log(HK_LOG_WARN, "inline exec alloc %s failed\n",
			       label);
			return -ENOMEM;
		}
		h->mem = (void *)mem;
		h->mem_size = HK_TRAMP_SIZE;
	}
	mem = (unsigned long)h->mem;

	pos = hk_inline_emit_entry(tramp, h, mem, target, kcfi_id, in,
				   false, false, 0, &orig_off);
	memset(&ctx, 0, sizeof(ctx));
	ctx.dst = tramp + pos;
	ctx.src = h->saved;
	ctx.tramp_start = addr;
	ctx.tramp_end = addr + HK_INLINE_PATCH_LEN;
	ctx.backup_start = mem + pos * 4;
	ctx.hook = h;
	ctx.ret_mode = ret_mode;

	for (i = 0; i < HK_INLINE_ENTRY_MAX; i++) {
		ctx.inst_addr = addr + i * 4;
		ret = hk_relo_inst(&ctx, saved[i]);
		if (ret) {
			hk_log(HK_LOG_WARN,
			       "inline relo %s insn %u refused %d\n",
			       label, i, ret);
			return ret;
		}
	}

	ctx.inst_addr = addr + HK_INLINE_PATCH_LEN;
	h->use_br_x17 = hk_relo_use_br(h, ret_mode,
				       addr + HK_INLINE_PATCH_LEN);
	ret = hk_relo_stub(&ctx, addr + HK_INLINE_PATCH_LEN, h->use_br_x17);
	if (ret) {
		return ret;
	}
	ret = hk_inline_write_tramp(h, (void *)mem, tramp,
				    (pos + ctx.count) * 4);
	if (ret) {
		return ret;
	}
	h->orig = mem + orig_off;
	if (in) {
		h->ctx.tramp = h->orig;
	}
	h->disabled = true;
	/* publish the completed trampoline */
	smp_wmb();
	return 0;
}

static __nocfi int hk_inline_stage(struct hk_inline *h, const char *sym,
				   unsigned long target, unsigned long addr,
				   bool detect_pac, u32 kcfi_id, u32 flags,
				   enum hk_inline_ret_mode ret_mode,
				   const struct hk_inline_ctx *in,
				   const struct hk_write *writer)
{
	u32 *tramp;
	unsigned long mem = 0;
	unsigned long patch_addr = addr;
	u32 saved[HK_INLINE_ENTRY_MAX];
	const char *label = sym ? sym : "?";
	u32 w0;
	u32 w1 = 0;
	u32 patch_insn = 0;
	u32 pad_pac = 0;
	u32 word_count;
	bool have_w1;
	bool br_stub;
	bool use_compact;
	bool need_xpac = false;
	bool nosafe_entry = !!(flags & HK_INLINE_F_NOSAFE_ENTRY);
	bool owned = false;
	u32 i;
	int ret;

	if (hk_inline_owner(h)) {
		return -EBUSY;
	}
	hk_inline_clear_fields(h);
	h->ret_mode = ret_mode;
	h->flags = flags;
	h->name = sym;
	if (writer) {
		h->has_writer = true;
		h->writer = *writer;
	}
	if (in) {
		h->ctx = *in;
	}
	tramp = kzalloc(HK_INLINE_TRAMP_BUF, GFP_KERNEL);
	if (!tramp) {
		hk_inline_clear_fields(h);
		return -ENOMEM;
	}

	if (!target || !hk_insn_addr_ok(target)) {
		hk_log(HK_LOG_WARN,
		       "inline target 0x%lx is not a valid kernel text addr\n",
		       target);
		ret = -ENODATA;
		goto err;
	}
	ret = hk_fetch_insn(addr, &w0);
	if (ret) {
		hk_log(HK_LOG_WARN, "inline %s entry is not readable\n", label);
		ret = -EFAULT;
		goto err;
	}
	saved[0] = w0;
	word_count = 1;
	for (i = 1; i < HK_INLINE_ENTRY_MAX; i++) {
		ret = hk_fetch_insn(addr + i * 4, &saved[i]);
		if (ret) {
			break;
		}
		word_count++;
	}
	have_w1 = word_count >= 2;
	if (have_w1) {
		w1 = saved[1];
	}
	for (i = 0; i < word_count; i++) {
		hk_inline_save_insn(h, i, saved[i]);
	}

	br_stub = hk_inline_br_stub(saved, word_count);
	if (!nosafe_entry &&
	    (w0 == HK_INS_MOV_X9_LR ||
	     (hk_is_pad(w0) && have_w1 && w1 == HK_INS_MOV_X9_LR) ||
	     br_stub)) {
		ret = -EOPNOTSUPP;
		goto err;
	}
	use_compact = hk_inline_select_compact(w0, w1, have_w1, addr,
					       &patch_addr, &patch_insn,
					       &need_xpac, &pad_pac);
	patch_addr = use_compact ? patch_addr : addr;
	mem = (unsigned long)hk_exec_alloc_near(HK_TRAMP_SIZE, patch_addr);
	if (!mem) {
		hk_log(HK_LOG_WARN, "inline exec alloc %s failed\n", label);
		ret = -ENOMEM;
		goto err;
	}
	h->mem = (void *)mem;
	h->mem_size = HK_TRAMP_SIZE;

	if (use_compact && hk_can_branch_b(patch_addr, mem)) {
		ret = hk_inline_stage_compact(h, label, addr, patch_addr,
					      patch_insn, pad_pac, need_xpac,
					      target, kcfi_id, ret_mode, in,
					      tramp, &owned);
		if (ret <= 0) {
			if (!ret) {
				kfree(tramp);
				return 0;
			}
			goto err;
		}
	}

	if (word_count < HK_INLINE_ENTRY_MAX) {
		ret = -EFAULT;
		goto err;
	}
	if (!nosafe_entry) {
		ret = hk_inline_short(saved, HK_INLINE_ENTRY_MAX);
		if (ret) {
			hk_log(HK_LOG_WARN,
			       "inline %s is shorter than the window, breakpoint route\n",
			       label);
			goto err;
		}
	}
	if (detect_pac && !nosafe_entry) {
		for (i = 0; i < HK_INLINE_ENTRY_MAX; i++) {
			if (saved[i] == HK_INSN_PACIASP ||
			    saved[i] == HK_INSN_PACIBSP) {
				break;
			}
		}
		if (i < HK_INLINE_ENTRY_MAX) {
			hk_log(HK_LOG_WARN,
			       "inline %s has a pac prologue, refusing the c wrapper form\n",
			       label);
			ret = -EOPNOTSUPP;
			goto err;
		}
	}
	ret = hk_inline_stage_window(h, label, addr, saved, target, kcfi_id,
				     ret_mode, in, tramp, &owned);
	if (ret) {
		goto err;
	}
	kfree(tramp);
	return 0;

err:
	if (h->guard_count) {
		hk_bti_guard_restore_locked(h->guard, h->guard_count);
		h->guard_count = 0;
	}
	if (owned) {
		hk_inline_release_locked(h);
	}
	if (h->mem) {
		hk_exec_free(h->mem, h->mem_size);
	}
	hk_inline_clear_fields(h);
	hk_log(HK_LOG_WARN, "inline %s failed %d\n", label, ret);
	kfree(tramp);
	return ret;
}

extern char hk_inline_decide_stub[];

static __nocfi int hk_inline_resolve_target(const struct hk_inline_cfg *in,
					    unsigned long *target_out,
					    bool *is_wrapper_out,
					    struct hk_inline_ctx *ctx_out)
{
	int forms;
	unsigned long target = 0;

	forms = !!(in->wrapper_sym || in->wrapper_addr) +
		!!(in->stub_sym || in->stub_addr) + !!in->decide;
	if (forms != 1)
		return -EINVAL;

	memset(ctx_out, 0, sizeof(*ctx_out));
	*is_wrapper_out = false;
	if (in->wrapper_sym || in->wrapper_addr) {
		if (in->wrapper_addr) {
			if (!hk_insn_addr_ok(in->wrapper_addr))
				return -EINVAL;
			target = in->wrapper_addr;
		} else {
			target = hk_resolve(in->wrapper_sym);
			if (!target || !hk_insn_addr_ok(target)) {
				hk_log(HK_LOG_WARN, "inline resolve %s failed\n",
				       in->wrapper_sym);
				return -ENODATA;
			}
		}
		*is_wrapper_out = true;
	} else if (in->stub_sym || in->stub_addr) {
		if (in->stub_addr) {
			if (!hk_insn_addr_ok(in->stub_addr))
				return -EINVAL;
			target = in->stub_addr;
		} else {
			target = hk_resolve(in->stub_sym);
			if (!target || !hk_insn_addr_ok(target)) {
				hk_log(HK_LOG_WARN, "inline resolve %s failed\n",
				       in->stub_sym);
				return -ENODATA;
			}
		}
		ctx_out->arg = in->arg;
	} else {
		target = (unsigned long)hk_inline_decide_stub;
		ctx_out->decide = in->decide;
		ctx_out->arg = in->arg;
	}
	*target_out = target;
	return 0;
}

static __nocfi noinline void
hk_inline_call_orig(void (*fn)(unsigned long, void *), unsigned long orig,
		    void *arg)
{
	fn(orig, arg);
}

__nocfi noinline int hk_inline_prepare(struct hk_inline *h,
				       const struct hk_inline_cfg *cfg)
{
	struct hk_inline_cfg in;
	struct hk_inline_ctx ctx_in;
	enum hk_inline_ret_mode ret_mode;
	unsigned long addr = 0;
	unsigned long target = 0;
	bool is_wrapper = false;
	u32 kcfi_id = 0;
	int ret;

	if (!h || !cfg) {
		return -EINVAL;
	}
	ret = hk_struct_in(&in, sizeof(in), cfg, cfg->size, sizeof(u32));
	if (ret) {
		return ret;
	}
	if (!in.sym && !in.addr) {
		return -EINVAL;
	}

	ret_mode = in.ret_mode ? in.ret_mode : h->ret_mode;
	if (ret_mode < HK_INLINE_RET_DEFAULT || ret_mode > HK_INLINE_BR_X17) {
		return -EINVAL;
	}

	ret = hk_inline_resolve_target(&in, &target, &is_wrapper, &ctx_in);
	if (ret) {
		return ret;
	}

	if (in.addr) {
		if (!hk_insn_addr_ok(in.addr)) {
			return -EINVAL;
		}
		addr = in.addr;
		if (!(in.flags & HK_INLINE_F_NO_FOLLOW)) {
			ret = hk_resolve_branch_chain(addr, &addr);
			if (ret) {
				return ret;
			}
		}
	} else {
		ret = hk_read_addr(in.sym, !(in.flags & HK_INLINE_F_NO_FOLLOW),
				   &addr);
		if (ret) {
			hk_log(HK_LOG_WARN, "inline resolve %s failed %d\n",
			       in.sym, ret);
			return -ENODATA;
		}
	}

	if (in.flags & HK_INLINE_F_HAS_KCFI) {
		kcfi_id = in.kcfi_id;
	} else if ((in.flags & HK_INLINE_F_AUTO_KCFI) && is_wrapper) {
		copy_from_kernel_nofault(&kcfi_id,
					 (const void *)(target - 4),
					 sizeof(kcfi_id));
	}

	mutex_lock(&g_inline_lock);
	if (hk_inline_is_freeing_locked(h)) {
		mutex_unlock(&g_inline_lock);
		return -EBUSY;
	}
	if (hk_inline_owner(h)) {
		mutex_unlock(&g_inline_lock);
		return -EBUSY;
	}
	ret = hk_inline_stage(h, in.sym, target, addr,
			      is_wrapper && !(in.flags & HK_INLINE_F_ALLOW_PAC),
			      kcfi_id, in.flags, ret_mode,
			      is_wrapper ? NULL : &ctx_in, in.write);
	mutex_unlock(&g_inline_lock);
	if (ret) {
		return ret;
	}

	if (in.orig_out) {
		WRITE_ONCE(*in.orig_out, (void *)h->orig);
		smp_wmb();
	}
	if (in.on_orig) {
		hk_inline_call_orig(in.on_orig, h->orig, in.orig_arg);
		smp_wmb();
	}
	return 0;
}

int hk_inline_enable(struct hk_inline *h)
{
	const struct hk_inline_own *own;
	u32 detour[HK_INLINE_ENTRY_MAX];
	u8 cur[HK_INLINE_PATCH_LEN];
	bool acquired = false;
	u32 pos = 0;
	int ret;

	mutex_lock(&g_inline_lock);
	if (!h) {
		mutex_unlock(&g_inline_lock);
		return -EINVAL;
	}
	if (hk_inline_is_freeing_locked(h)) {
		mutex_unlock(&g_inline_lock);
		return -EBUSY;
	}
	if (!h->addr || !h->mem) {
		mutex_unlock(&g_inline_lock);
		return -EINVAL;
	}
	if (h->window != HK_INLINE_COMPACT_LEN &&
	    h->window != HK_INLINE_PATCH_LEN) {
		mutex_unlock(&g_inline_lock);
		return -EINVAL;
	}
	own = hk_inline_owner(h);
	if (!own) {
		ret = hk_inline_own(h, h->name, h->addr, h->window);
		if (ret) {
			mutex_unlock(&g_inline_lock);
			return ret;
		}
		acquired = true;
	} else if (own->start != h->addr || own->len != h->window) {
		mutex_unlock(&g_inline_lock);
		return -EBUSY;
	}
	if (!h->disabled) {
		mutex_unlock(&g_inline_lock);
		return 0;
	}
	if (hk_read_code(h->addr, cur, h->window)) {
		ret = -EFAULT;
		goto err_owner;
	}
	if (memcmp(cur, h->saved, h->window)) {
		hk_log(HK_LOG_WARN, "inline %s entry changed since prepare\n",
		       h->name ? h->name : "?");
		ret = -EAGAIN;
		goto err_owner;
	}

	if (h->window == HK_INLINE_COMPACT_LEN) {
		detour[0] = hk_enc_b(h->addr, (unsigned long)h->mem);
	} else {
		detour[pos++] = HK_INS_BTI_JC;
		detour[pos++] = HK_INS_LDR_X17;
		detour[pos++] = HK_INS_RET_X17;
		hk_tramp_emit_u64(detour, &pos, (unsigned long)h->mem);
	}
	ret = hk_engine_write_by(h, (void *)h->addr, detour, h->window);
	if (ret) {
		int ret2;

		ret2 = hk_engine_write_by(h, (void *)h->addr, h->saved,
					  h->window);
		if (ret2) {
			acquired = false;
			h->disabled = false;
			h->pending = true;
			hk_inline_pending_add_locked(h);
		}
		ret = -EIO;
		goto err_owner;
	}
	h->disabled = false;
	mutex_unlock(&g_inline_lock);

	hk_log(HK_LOG_INFO, "inline %s addr=0x%lx tramp=0x%lx br_x17=%u\n",
	       h->name ? h->name : "addr", h->addr, (unsigned long)h->mem,
	       h->use_br_x17 ? 1 : 0);
	return 0;

err_owner:
	if (acquired) {
		hk_inline_release_locked(h);
	}
	mutex_unlock(&g_inline_lock);
	return ret;
}

int hk_inline_install(struct hk_inline *h, const struct hk_inline_cfg *cfg)
{
	int ret;

	ret = hk_inline_prepare(h, cfg);
	if (ret) {
		return ret;
	}
	ret = hk_inline_enable(h);
	if (ret) {
		if (!READ_ONCE(h->pending)) {
			hk_inline_free(h);
		}
		return ret;
	}
	return 0;
}

#ifndef HK_NO_COMPAT
__nocfi int hk_inline_hook_ops(struct hk_inline *h,
			       const struct hk_inline_ops *ops)
{
	struct hk_inline_cfg cfg;

	if (!h || !ops || !ops->sym)
		return -EINVAL;

	memset(&cfg, 0, sizeof(cfg));
	cfg.size = sizeof(cfg);
	cfg.sym = ops->sym;
	cfg.wrapper_sym = ops->wrapper_sym;
	cfg.stub_sym = ops->stub_sym;
	cfg.decide = ops->decide;
	cfg.arg = ops->arg;
	cfg.ret_mode = ops->ret_mode;
	return hk_inline_install(h, &cfg);
}

__nocfi int hk_inline_hook(struct hk_inline *h, const char *sym,
			   const char *wrapper_sym)
{
	struct hk_inline_cfg cfg;

	if (!h || !sym || !wrapper_sym)
		return -EINVAL;

	memset(&cfg, 0, sizeof(cfg));
	cfg.size = sizeof(cfg);
	cfg.sym = sym;
	cfg.wrapper_sym = wrapper_sym;
	return hk_inline_install(h, &cfg);
}
#endif

int hk_inline_disable(struct hk_inline *h)
{
	mutex_lock(&g_inline_lock);
	if (!h) {
		mutex_unlock(&g_inline_lock);
		return -EINVAL;
	}
	if (hk_inline_is_freeing_locked(h)) {
		mutex_unlock(&g_inline_lock);
		return -EBUSY;
	}
	if (!h->addr) {
		mutex_unlock(&g_inline_lock);
		return -EINVAL;
	}
	if (h->window != HK_INLINE_COMPACT_LEN &&
	    h->window != HK_INLINE_PATCH_LEN) {
		mutex_unlock(&g_inline_lock);
		return -EINVAL;
	}
	if (!h->disabled &&
	    hk_engine_write_by(h, (void *)h->addr, h->saved, h->window)) {
		mutex_unlock(&g_inline_lock);
		return -EIO;
	}
	h->disabled = true;
	hk_inline_release_locked(h);
	mutex_unlock(&g_inline_lock);
	return 0;
}

void hk_inline_free(struct hk_inline *h)
{
	struct hk_inline_freeing fnode = { .hook = h };
	struct hk_inline_guard guards[HK_INLINE_GUARD_MAX];
	void *mem;
	size_t mem_size;
	u32 guard_count;

	mutex_lock(&g_inline_lock);
	if (!h || hk_inline_is_freeing_locked(h)) {
		mutex_unlock(&g_inline_lock);
		return;
	}
	if (h->addr && !h->disabled) {
		mutex_unlock(&g_inline_lock);
		hk_notice(HK_NOTICE_FREE_BEFORE_DISABLE,
			  h->name ? h->name : "unnamed hook");
		return;
	}
	list_add(&fnode.list, &g_inline_freeing);
	mem = h->mem;
	mem_size = h->mem_size;
	guard_count = min_t(u32, h->guard_count, HK_INLINE_GUARD_MAX);
	memcpy(guards, h->guard, guard_count * sizeof(*guards));
	mutex_unlock(&g_inline_lock);

	if (mem) {
		hk_wait_tasks_rcu();
	}

	mutex_lock(&g_inline_lock);
	list_del(&fnode.list);
	hk_bti_guard_restore_locked(guards, guard_count);
	hk_inline_clear_fields(h);
	hk_inline_release_locked(h);
	mutex_unlock(&g_inline_lock);

	if (mem) {
		hk_exec_free(mem, mem_size);
	}
}

static void hk_inline_pending_add_locked(struct hk_inline *h)
{
	struct hk_inline_pending *ent;

	list_for_each_entry(ent, &g_inline_pending, list) {
		if (ent->hook == h) {
			return;
		}
	}
	ent = kzalloc(sizeof(*ent), GFP_KERNEL);
	if (!ent) {
		return;
	}
	ent->hook = h;
	list_add(&ent->list, &g_inline_pending);
}

static void hk_inline_pending_add(struct hk_inline *h)
{
	mutex_lock(&g_inline_lock);
	hk_inline_pending_add_locked(h);
	mutex_unlock(&g_inline_lock);
}

static void hk_inline_pending_del(struct hk_inline *h)
{
	struct hk_inline_pending *ent;

	mutex_lock(&g_inline_lock);
	list_for_each_entry(ent, &g_inline_pending, list) {
		if (ent->hook != h)
			continue;
		list_del(&ent->list);
		mutex_unlock(&g_inline_lock);
		kfree(ent);
		return;
	}
	mutex_unlock(&g_inline_lock);
}

/*
 * the three stage unload. disable first, so no core can fetch the detour again.
 * then one tasks RCU grace period, which is what waits for a core that already
 * fetched the detour and is inside the trampoline, the kernel uses the same
 * flavour for its own text pokes. the free comes last, after both. a hook whose
 * entry could not be restored stays live and pending for hk_inline_exit
 */
int hk_inline_remove(struct hk_inline *h)
{
	int ret;

	if (!h)
		return -EINVAL;
	ret = hk_inline_disable(h);
	if (ret) {
		h->pending = true;
		hk_inline_pending_add(h);
		hk_log(HK_LOG_WARN,
		       "inline remove %s parked, the entry is still patched\n",
		       h->name ? h->name : "?");
		return ret;
	}
	hk_inline_free(h);
	h->pending = false;
	hk_inline_pending_del(h);
	return 0;
}

#ifndef HK_NO_COMPAT
void hk_inline_unhook(struct hk_inline *h)
{
	(void)hk_inline_remove(h);
}
#endif

unsigned int hk_inline_pending(void)
{
	unsigned int count = 0;
	struct hk_inline_pending *ent;
	struct hk_inline_own *own;

	mutex_lock(&g_inline_lock);
	list_for_each_entry(ent, &g_inline_pending, list)
		count++;
	list_for_each_entry(own, &g_inline_owned, list)
		count++;
	mutex_unlock(&g_inline_lock);
	return count;
}

void hk_inline_exit(void)
{
	struct hk_inline_own *own;
	struct hk_inline_own *own_tmp;
	struct hk_inline_pending *ent;
	struct hk_inline_pending *tmp;
	LIST_HEAD(active);
	LIST_HEAD(work);

	mutex_lock(&g_inline_lock);
	list_splice_init(&g_inline_owned, &active);
	mutex_unlock(&g_inline_lock);

	list_for_each_entry_safe(own, own_tmp, &active, list) {
		list_del(&own->list);
		if (own->hook && hk_inline_remove(own->hook)) {
			bool pending = false;

			mutex_lock(&g_inline_lock);
			list_for_each_entry(ent, &g_inline_pending, list) {
				if (ent->hook == own->hook) {
					pending = true;
					break;
				}
			}
			if (!pending) {
				list_add(&own->list, &g_inline_owned);
			}
			mutex_unlock(&g_inline_lock);
			if (!pending) {
				continue;
			}
		}
		kfree(own);
	}

	mutex_lock(&g_inline_lock);
	list_splice_init(&g_inline_pending, &work);
	mutex_unlock(&g_inline_lock);

	list_for_each_entry_safe(ent, tmp, &work, list) {
		if (hk_inline_disable(ent->hook)) {
			hk_log(HK_LOG_WARN, "inline %s still patched\n",
			       ent->hook->name ? ent->hook->name : "?");
			continue;
		}
		list_del(&ent->list);
		hk_inline_free(ent->hook);
		ent->hook->pending = false;
		kfree(ent);
	}

	mutex_lock(&g_inline_lock);
	list_splice_tail(&work, &g_inline_pending);
	mutex_unlock(&g_inline_lock);
}

/* br carries its register in rn, the literal loads and the moves in rd */
static __nocfi u32 hk_stub_rn(u32 insn)
{
	return (insn >> 5) & 0x1F;
}

static __nocfi u32 hk_stub_rd(u32 insn)
{
	return insn & 0x1F;
}

/*
 * exact stubs only. the relocation tables leave br, brk, movz and movk out, so
 * they are spelled out here, and anything else has to stay plain: a stub that
 * passes for a prologue is the answer a caller cannot recover from
 */
static __nocfi enum hk_inline_state hk_stub_state(const u32 *win,
						  const char **reason)
{
	const u32 *s = win;
	int left = HK_INLINE_ENTRY_MAX;
	u32 rd;
	int i;

	if (hk_is_pad(win[0])) {
		s++;
		left--;
	}
	/* ftrace may follow a landing pad */
	if (s[0] == HK_INS_MOV_X9_LR) {
		*reason = left >= 2 && hk_insn_type(s[1]) == HK_INST_BL ?
			  "ftrace call site at entry" : "ftrace patch site at entry";
		return HK_INLINE_PATCHSITE;
	}
	rd = hk_stub_rd(s[0]);
	if (hk_is_br(s[0])) {
		*reason = "br at entry";
		return HK_INLINE_HOOKED;
	}
	if (hk_is_brk(s[0])) {
		*reason = "brk at entry";
		return HK_INLINE_HOOKED;
	}
	/* a b behind a pad the branch walk does not cross, bti is outside
	 * hk_is_hint, so the hook would patch this entry and not its target */
	if (hk_is_b(s[0])) {
		*reason = "direct b at entry";
		return HK_INLINE_BRANCHED;
	}
	if (left >= 2 && hk_insn_type(s[0]) == HK_INST_LDR_64) {
		if (hk_stub_rn(s[1]) == rd) {
			if (hk_is_br(s[1])) {
				*reason = "ldr br stub at entry";
				return HK_INLINE_HOOKED;
			}
			if ((s[1] & HK_INSN_RET_MASK) == HK_INSN_RET_VAL) {
				*reason = "ldr ret stub at entry";
				return HK_INLINE_HOOKED;
			}
		}
	}
	if ((s[0] & HK_INS_MOV_MASK) == HK_INS_MOVZ) {
		for (i = 1; i < left; i++) {
			if (hk_stub_rn(s[i]) == rd) {
				if (hk_is_br(s[i])) {
					*reason = "movz br stub at entry";
					return HK_INLINE_HOOKED;
				}
				if ((s[i] & HK_INSN_RET_MASK) == HK_INSN_RET_VAL) {
					*reason = "movz ret stub at entry";
					return HK_INLINE_HOOKED;
				}
			}
			if ((s[i] & HK_INS_MOV_MASK) != HK_INS_MOVK ||
			    hk_stub_rd(s[i]) != rd) {
				break;
			}
		}
	}
	return HK_INLINE_PLAIN;
}

__nocfi int hk_inline_analyze(const char *sym, unsigned long addr, bool follow,
			      bool check_collide, struct hk_inline_plan *out)
{
	struct hk_relo_ctx ctx;
	u8 raw[HK_INLINE_PATCH_LEN];
	u32 scratch[HK_PROBE_SCRATCH];
	unsigned long target;
	u32 i;
	int ret;

	if ((!sym && !addr) || !out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	out->state = HK_INLINE_UNRESOLVED;
	out->reason = "symbol not resolved";

	if (!addr && sym)
		addr = hk_resolve(sym);
	if (!addr)
		return 0;
	if (!hk_insn_addr_ok(addr)) {
		out->addr = addr;
		out->state = HK_INLINE_UNSUPPORTED;
		out->reason = "not a valid kernel text address";
		return 0;
	}
	out->addr = addr;

	target = addr;
	if (follow) {
		if (hk_resolve_branch_chain_log(addr, &target,
						HK_INLINE_DEFAULT_HOPS,
						out->hops, &out->hop_count,
						ARRAY_SIZE(out->hops))) {
			out->entry_flags |= HK_ENTRY_F_FAULT;
			out->state = HK_INLINE_UNREADABLE;
			out->reason = "entry not readable";
			return 0;
		}
		if (!hk_insn_addr_ok(target)) {
			out->target = target;
			out->state = HK_INLINE_UNSUPPORTED;
			out->reason = "not a kernel address";
			return 0;
		}
	} else {
		out->hops[0] = addr;
		out->hop_count = 1;
	}
	if (target != addr)
		out->entry_flags |= HK_ENTRY_F_THUNK;
	out->target = target;

	if (hk_read_code(target, raw, sizeof(raw))) {
		out->entry_flags |= HK_ENTRY_F_FAULT;
		out->state = HK_INLINE_UNREADABLE;
		out->reason = "entry not readable";
		return 0;
	}
	out->entry_flags |= HK_ENTRY_F_READABLE;
	for (i = 0; i < HK_INLINE_ENTRY_MAX; i++)
		out->insns[i] = hk_get_insn(raw + i * 4);
	out->insn_count = HK_INLINE_ENTRY_MAX;

	for (i = 0; i < HK_INLINE_ENTRY_MAX; i++) {
		if (hk_insn_is_bti(out->insns[i])) {
			out->entry_flags |= HK_ENTRY_F_BTI;
		}
		if (out->insns[i] == HK_INSN_PACIASP ||
		    out->insns[i] == HK_INSN_PACIBSP) {
			out->entry_flags |= HK_ENTRY_F_PAC;
		}
	}
	for (i = 0; i < HK_INLINE_ENTRY_MAX && hk_insn_is_pad(out->insns[i]); i++)
		out->pad_count++;

	if (hk_inline_short(out->insns, HK_INLINE_ENTRY_MAX))
		out->entry_flags |= HK_ENTRY_F_SHORT;

	if (check_collide &&
	    hk_inline_collide(sym, target, HK_INLINE_PATCH_LEN,
			      &out->collide_addr)) {
		out->state = HK_INLINE_COLLISION;
		out->reason = "window owned by a live hook";
		return 0;
	}

	out->state = hk_stub_state(out->insns, &out->reason);
	if (out->state == HK_INLINE_HOOKED)
		out->entry_flags |= HK_ENTRY_F_HOOKED;
	else if (out->state == HK_INLINE_PATCHSITE)
		out->entry_flags |= HK_ENTRY_F_PATCHSITE;
	if (out->state != HK_INLINE_PLAIN)
		return 0;

	memset(&ctx, 0, sizeof(ctx));
	ctx.dst = scratch;
	ctx.src = raw;
	ctx.tramp_start = target;
	ctx.tramp_end = target + HK_INLINE_PATCH_LEN;
	for (i = 0; i < HK_INLINE_ENTRY_MAX; i++) {
		ctx.inst_addr = target + i * 4;
		ret = hk_relo_inst(&ctx, out->insns[i]);
		if (ret) {
			struct hk_relo_ctx cctx;
			unsigned long caddr = 0;
			u32 cinsn = 0;
			u32 pad_pac = 0;
			bool need_xpac = false;

			if (hk_inline_select_compact(out->insns[0],
						     out->insns[1], true,
						     target, &caddr, &cinsn,
						     &need_xpac, &pad_pac)) {
				memset(&cctx, 0, sizeof(cctx));
				cctx.dst = scratch;
				cctx.src = raw;
				cctx.inst_addr = caddr;
				cctx.tramp_start = caddr;
				cctx.tramp_end = caddr + HK_INLINE_COMPACT_LEN;
				if (!hk_relo_inst(&cctx, cinsn)) {
					ctx.count = cctx.count;
					break;
				}
			}
			out->state = HK_INLINE_UNSUPPORTED;
			out->reason = "entry operand points into the patched window";
			return 0;
		}
	}
	out->relo_words = ctx.count;

	if (target != addr) {
		out->state = HK_INLINE_BRANCHED;
		out->reason = "direct b at entry";
		return 0;
	}
	out->state = HK_INLINE_PLAIN;
	out->reason = "no branch stub found";
	return 0;
}

#ifndef HK_NO_COMPAT
__nocfi int hk_inline_probe(const char *sym, struct hk_inline_probe *out)
{
	struct hk_inline_plan plan;
	int ret;

	if (!sym || !out)
		return -EINVAL;
	ret = hk_inline_analyze(sym, 0, true, true, &plan);
	if (ret)
		return ret;

	memset(out, 0, sizeof(*out));
	out->addr = plan.addr;
	out->target = plan.target;
	out->patch_len = HK_INLINE_PATCH_LEN;
	out->state = plan.state;
	out->reason = plan.reason;
	out->collide_addr = plan.collide_addr;
	return 0;
}
#endif
