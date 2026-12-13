# HooKern API

kernel hook library. resolves symbols through a pointer injected resolver,
inspects targets and page tables without writing kernel memory, writes
read only memory through caller selected routes, hooks functions through
inline detours or breakpoints, replaces tracked pointer slots, and filters
signals.

legacy v1 entry points remain compatible through wrappers unless built
with `-DHK_NO_COMPAT`.

## Layout injection

the library never links a layout source. kernel layout capability comes from
the callbacks in `struct hk_env`, passed once to `hk_env_init`. on old CFI
kernels an injected resolver wrapper must be a `__nocfi` function around
`kallrecon_klp`, passing a raw pointer whose indirect check tag misses
trips a CFI panic.

input and output descriptors carry a leading `u32 size` (and `u32 flags` on
configurable inputs) and initialize with `*_INIT` macros (`{ .size = sizeof(...) }`).
`hk_struct_in` rejects descriptors smaller than the required prefix with
`-EINVAL` and zero pads trailing fields from older callers.

```c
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

#define HK_ENV_INIT { .size = sizeof(struct hk_env) }
```

`resolve` is mandatory. `alloc_exec` and `free_exec` must either both be set
or both be NULL. when optional callbacks are NULL, `write` falls back to
`hk_write_kernel`, `alloc_exec` and `free_exec` fall back to resolved
`__vmalloc_node_range` (`__vmalloc_node_range_noprof` on 6.12+) with
`PAGE_KERNEL_EXEC` and `vfree`, `log` prints via `printk` prefixed with
`[lkmhook]`, and `addr_valid` uses `hk_ker_addr_ok`.

## What a build compiles in

the library is a core and a set of groups, and a consumer links the ones it
uses. the core is `hk` and `hk_ksym`, which everything needs. a consumer
may include `"hk_api.h"` as the umbrella header or include per group
headers directly, and pass `HK_LSM=1` for LSM hooks, `HK_NO_COMPAT=1` to
strip v1 compatibility wrappers, or `HK_NO_PA=1` (`-DHK_NO_PA`) to translate
linear map addresses directly through resolved `memstart_addr` instead of
emitting `__pa()` (preventing `kimage_voffset` and `memstart_addr` module
relocations on older compilers). setting `HK_ENV_F_LM_DIRECT` in
`hk_env.flags` selects the same resolved linear translation path at runtime.

| group | objects | flag | needs |
|---|---|---|---|
| core | hk hk_ksym | required | KallRecon headers |
| patch | hk_patch hk_flush | HK_NO_PATCH | core |
| inspect | hk_inspect | HK_NO_INSPECT | core |
| hook | hk_hook | HK_NO_HOOK | core, selected engines |
| inline | hk_inline hk_inline_stub | HK_NO_INLINE | patch |
| kprobe | hk_kprobe | HK_NO_KPROBE | core |
| kretprobe | hk_kretprobe | HK_NO_KRETPROBE | core |
| slot | hk_slot | HK_NO_SLOT | patch |
| signal | hk_signal | HK_NO_SIGNAL | kprobe |
| cfi | hk_cfi | HK_NO_CFI | patch |
| lsm | hk_lsm (`CONFIG_HK_LSM`) | HK_NO_LSM | patch |
| binder | hk_binder | HK_NO_BINDER | hook |
| xref | hk_xref | HK_NO_XREF | core |
| compat ptr | hk_ptr | HK_NO_PTR | patch |
| compat sighook | hk_sighook | HK_NO_SIGHOOK | kprobe |
| compat redir | hk_redir | HK_NO_REDIR | kprobe, kretprobe, inline, patch |

optional subsystems (`hook`, `slot`, `signal`, `cfi`, `lsm`, `binder`)
register teardown handlers at runtime through `hk_exit_register`, so
leaving an unused `.o` out of the link leaves no dangling reference in
`hk.o`. the `HK_NO_<GROUP>` flag omits that group's header from `hk_api.h`
and turns internal core calls into no ops, while calling a group's own
entry point without linking its object remains a link error.

**the notice, and what the library does not check by itself.** a refusal
the library carries on from is reported through one function pointer, and
the build installs none to get the default:

	enum hk_notice {
		HK_NOTICE_FREE_BEFORE_DISABLE = 0,
		HK_NOTICE_RELO_TABLE,
	};
	typedef void (*hk_notify_fn)(enum hk_notice what, const char *detail);
	void hk_notice_set(hk_notify_fn fn);

the default prints with pr_warn, the level this library uses for a
condition it refused and carried on from. `hk_notice_set(NULL)` silences
every notice, and a caller that wants to count them or trip its own
assertion installs its own function. the notice runs where the refusal
happens, in process context, and it must not sleep.

**int hk_relo_check(void)** reconciles the relocator. every instruction
class is emitted once into a scratch trampoline and the words it wrote are
compared with the length table, which is what turns an address inside the
window into the address the same instruction has in the trampoline. the
library never runs this by itself, so a caller or self test that changed
the relocator invokes it. it allocates nothing, takes no lock and does not
sleep. 0 when every class agrees, -EIO when one does not, and the notice
names it.

## Lifecycle

**int hk_env_init(const struct hk_env *env)**

the one call that starts everything. `env` is copied by value, the caller
does not need to keep it alive. returns 0 on success, -EINVAL when `env` is
NULL, `size` is smaller than `offsetofend(struct hk_env, resolve)`,
`resolve` is NULL, or `alloc_exec` / `free_exec` is half specified.
-EALREADY when already initialized, call `hk_env_exit` first.

**void hk_env_exit(void)**

runs every subsystem registered with `hk_exit_register` plus `kprobe`,
`kretprobe` and `inline` teardown passes, restoring every tracked slot and
removing installed probes and detours. symbol resolution and injected
`addr_valid` remain active during the teardown sweep so exit paths can
look up helper functions such as `unregister_kprobe` and
`synchronize_rcu_tasks`, then stop calling consumer pointers once the sweep
completes. safe to call multiple times.

**unsigned int hk_env_pending(void)**

returns the total count of live hooks, failed unhooks and inflight pinned
calls still active across core and registered subsystems.

**void hk_env_wait_exit(void)**

the end of a module's exit path, for a module whose kernel text or slots
still point into a hook. it retries `hk_env_exit` every 60 seconds
(`ssleep(60)`) and only returns once `hk_env_pending` reaches zero. rmmod
unmaps module text and data as soon as exit returns, so a live hook
without this points into freed memory.

**unsigned long hk_resolve(const char *name)**

queries the injected resolver during active lifecycle or `hk_env_exit`
teardown and returns its validated address directly; it does not follow
CFI stubs. `hk_inline_prepare` follows branch thunks unless
`HK_INLINE_F_NO_FOLLOW` is set. returns 0 when `name` is NULL, unresolved,
invalid, or outside active lifecycle.

**unsigned long hk_resolve_next(unsigned long addr)**

queries `env->resolve_next(addr)` and checks `next > addr` and
`hk_addr_valid(next)`. returns 0 when unset or invalid.

**void \*hk_exec_alloc(size_t size)** and **void hk_exec_free(void \*mem, size_t size)**

allocate and free executable trampoline memory via the injected hooks or
resolved kernel fallback.

**void \*hk_exec_alloc_near(size_t size, unsigned long target)**

allocates executable memory, first trying within 127 MiB of non zero
`target` in the kernel fallback, then the full vmalloc range. the injected
`alloc_exec` callback still takes only `size` and `alloc_arg`, so proximity
is a hint; callers check branch range. free with `hk_exec_free`.

**void hk_log(enum hk_log_level level, const char *fmt, ...)**

logs at `HK_LOG_ERR`, `HK_LOG_WARN` or `HK_LOG_INFO` through injected
`env->log` or `printk`.

**void hk_wait_tasks_rcu(void)**

resolves and calls `synchronize_rcu_tasks` so cores executing inside a
removed trampoline or callback finish before backing memory is freed. warns
once if `synchronize_rcu_tasks` cannot be resolved.

**void hk_exit_register(struct hk_exit_ops *ops)**

registers a subsystem cleanup descriptor (`exit` and `pending`) so
`hk_env_exit` and `hk_env_pending` cover it without creating static link
dependencies.

**indirect calls without CFI panic (`HK_CALL`)**

`hk_nocfi_call0` through `hk_nocfi_call8` and macros `HK_CALL(fn, ...)`,
`HK_CALL_AS(type, fn, ...)`, `HK_CALL_VOID(fn, ...)` call an `unsigned long`
function pointer or inline `orig` trampoline through `__nocfi` thunks so
Clang CFI and KCFI forward edge checks do not trap. `HK_CALL_NOCFI`,
`HK_CALL_NOCFI_RET` and `HK_CALL_NOCFI_VOID` exist as aliases.

```c
long ret = HK_CALL_AS(long, orig_fn, arg0, arg1);
```

## Symbols

**int hk_ksym_register(const struct hk_sym *table)**

batch resolve a `{ .name = NULL }` terminated table, optional `fallback`
name per entry, values stored through `storage`. returns 0 when every
`required` entry resolves, -EINVAL on NULL `table`, -ENOENT when any
required entry fails.

```c
struct hk_sym {
	const char *name;
	const char *fallback;
	void **storage;
	bool required;
};
```

## Inspection

read only inspection of a target symbol or address before hooking. writes
nothing, allocates no executable memory and takes no text write lock.

**int hk_inspect(const char \*sym, unsigned long addr, u32 flags, struct hk_inspect_info \*out)**

collects branch hops (following unconditional `b` stubs unless
`HK_INSPECT_F_NO_FOLLOW`), decoded entry window words and `HK_ENTRY_F_*`
flags, page table `struct hk_route` (`HK_INSPECT_F_ROUTE`), kprobe address
gate bits `kp_gates`, `kp_state` and landing word `kp_pad_addr`
(`HK_INSPECT_F_KPROBE`), and inline relocator feasibility, word count and
live window collision (`HK_INSPECT_F_INLINE`, skipped by
`HK_INSPECT_F_NO_COLLIDE`).

when `(flags & HK_INSPECT_F_ALL) == 0`, defaults to `HK_INSPECT_F_ALL`.
route and kprobe checks inspect the followed `target` when available.
returns 0 even when `sym` fails to resolve (reporting `addr = 0`,
`inline_state = HK_INLINE_UNRESOLVED`, `kp_state = HK_KPROBE_UNRESOLVED`),
and -EINVAL on bad arguments or `out->size < sizeof(u32)`. `hk_inspect_sym`
and `hk_inspect_addr` are shorthand wrappers with default flags.

```c
#define HK_INSPECT_HOPS_MAX	8
#define HK_INSPECT_WORDS_MAX	HK_INLINE_ENTRY_MAX

#define HK_INSPECT_F_ROUTE		(1U << 0)
#define HK_INSPECT_F_ENTRY		(1U << 1)
#define HK_INSPECT_F_KPROBE		(1U << 2)
#define HK_INSPECT_F_INLINE		(1U << 3)
#define HK_INSPECT_F_ALL		(HK_INSPECT_F_ROUTE | HK_INSPECT_F_ENTRY | \
					 HK_INSPECT_F_KPROBE | HK_INSPECT_F_INLINE)
#define HK_INSPECT_F_NO_FOLLOW		(1U << 4)
#define HK_INSPECT_F_NO_COLLIDE		(1U << 5)

struct hk_inspect_info {
	u32 size;
	u32 ask_flags;
	const char *sym;
	unsigned long addr;
	unsigned long target;

	u32 hop_count;
	unsigned long hops[HK_INSPECT_HOPS_MAX];

	u32 entry_flags;
	u32 pad_count;
	u32 insns[HK_INSPECT_WORDS_MAX];
	u32 insn_count;

	bool route_ok;
	struct hk_route route;

	u32 kp_gates;
	int kp_state;
	const char *kp_reason;
	unsigned long kp_pad_addr;

	bool inline_ok;
	u32 inline_words;
	unsigned long collide_addr;
	int inline_state;
	const char *inline_reason;
};

#define HK_INSPECT_INIT { .size = sizeof(struct hk_inspect_info) }
```

`entry_flags` carries `HK_ENTRY_F_*` defined in `hk_insn.h`:

	HK_ENTRY_F_READABLE   all entry words read via copy_from_kernel_nofault
	HK_ENTRY_F_FAULT      read fault inside the 5 word entry window
	HK_ENTRY_F_BTI        entry window contains a bti landing pad
	HK_ENTRY_F_PAC        entry window contains paciasp or pacibsp
	HK_ENTRY_F_THUNK      entry began with unconditional branch hops
	HK_ENTRY_F_SHORT      ret, br or b appears before the 5th word
	HK_ENTRY_F_PATCHSITE  entry starts with mov x9, x30 (0xAA1E03E9) ftrace preamble
	HK_ENTRY_F_HOOKED     entry starts with br, brk, ldr+br, or movz/movk+br stub

`hk_insn.h` also provides instruction predicates (`hk_insn_is_b`,
`hk_insn_is_bl`, `hk_insn_is_ret`, `hk_insn_is_br`, `hk_insn_is_bcond`,
`hk_insn_is_cbz`, `hk_insn_is_cbnz`, `hk_insn_is_tbz`, `hk_insn_is_tbnz`,
`hk_insn_is_nop`, `hk_insn_is_stp_fp_lr`) and signed offset decoders
(`hk_insn_decode_imm26`, `hk_insn_decode_imm19`, `hk_insn_decode_imm14`).

## Patch

writing kernel text and read only data. a call names the mechanism it wants,
the library keeps no state about which one is right, and a fallback, a
retry or a test before the write is written by the caller:

**int hk_write_kernel(void *dst, const void *src, size_t len)** validates
4 byte alignment on `dst` and `len` (-EINVAL) and `hk_addr_valid` (-EIO),
then calls the kernel's `aarch64_insn_patch_text` under `cpus_read_lock`,
up to `HK_PATCH_INSNS_MAX` instructions. the kernel sends every address
that is not its own text to `vmalloc_to_page`, which pre 5.13 returns a
NULL page on block mapped or non vmalloc kernel image data and trips
`BUG_ON(!page)`. for those addresses `hk_write_kernel` automatically routes
to `hk_write_fixmap` so nothing panics.

**int hk_write_run(void *dst, const void *src, size_t len, const struct hk_write \*w)**
is the same write with every mechanism named by the caller: the translation
(`hk_va_walk_pa`, `hk_va_to_pa`, or one of its own, NULL meaning the walk),
the slot (`HK_SLOT_LIBRARY`, `HK_SLOT_KERNEL`, or `HK_SLOT_OWN`), `mm`,
`flush`, `mkwrite`, `pte_of`, whether a fault stops the store (`nofault`),
and whether the result is verified (`verify`). a zeroed descriptor is
`HK_SLOT_LIBRARY` with no read back. **int hk_write_poke(...)** is
`HK_SLOT_KERNEL` with `nofault = true` and `verify = true`.

```c
#define HK_SLOT_LIBRARY 0
#define HK_SLOT_KERNEL  1
#define HK_SLOT_OWN     2

struct hk_write {
	struct mm_struct *mm;
	unsigned long (*to_pa)(unsigned long va);
	void (*flush)(struct mm_struct *mm, unsigned long va);
	pte_t (*mkwrite)(pte_t pte);
	pte_t *(*pte_of)(struct mm_struct *mm, unsigned long va, int *level);
	int slot;
	bool nofault;
	bool verify;
};
```

**int hk_write_window(void *dst, const void *src, size_t len, const struct hk_write *w, int (\*fn)(void \*ctx, void \*addr, size_t len), void \*ctx)**
maps the `HK_SLOT_OWN` page write window once per page and lets the caller
run `fn` inside it (or writes `src` when `fn` is NULL).

**int hk_write_fixmap(void *dst, const void *src, size_t len)** and
**int hk_write_fixmap_by(void *dst, const void *src, size_t len, unsigned long (\*to_pa)(unsigned long va))**
write per page through this build's fixmap slot using `hk_va_walk_pa` or
`to_pa`.

**int hk_write_direct(void \*dst, const void \*src, size_t len)** writes
directly where kernel already mapped the page writable.

**int hk_write_one(void *dst, u32 insn)** writes one 32 bit instruction via
`aarch64_insn_write`, safe in atomic context.

**int hk_write_text(void *dst, const void *src, size_t len)** uses
`env->write` if set in `hk_env_init`, or `hk_write_kernel` when NULL.

every primitive except `hk_write_direct` and `hk_write_one` may sleep and
must run in process context. all clean dcache and invalidate icache over
the written range and leave no mapping open on exit or error.

**void hk_flush_icache_range(unsigned long start, unsigned long end)** and
**void hk_flush_dcache(unsigned long addr, size_t len)**

`hk_flush_icache_range` cleans dcache to PoU and invalidates icache over
`[start, end)`, finishing with `dsb ish; isb`. `hk_flush_dcache` cleans
`[addr, addr + len)` to PoU and finishes with `dsb ish`. both use cache
line sizes from `CTR_EL0`, accept unaligned ranges and may run in atomic
context; empty ranges do nothing.

**route queries:**

```c
enum hk_va_kind {
	HK_VA_IMAGE_TEXT = 0,
	HK_VA_IMAGE_DATA,
	HK_VA_LINEAR,
	HK_VA_VMALLOC,
	HK_VA_USER,
};

struct hk_route {
	int kind;
	int level;
	bool block_map;
	bool writable;
	bool maps;
};
```

`hk_va_to_pa`, `hk_va_walk_pa`, `hk_va_kind`, `hk_va_level`,
`hk_va_writable`, `hk_va_maps`, `hk_va_maps_by` and `hk_route_probe` read
translation and descriptor flags without writing anything (`level` 0 is 4K
PTE, above 0 is a block mapping where `HK_SLOT_OWN` returns -EOPNOTSUPP).

**int hk_patch_write(void *dst, unsigned long val)** and
**int hk_patch_write_by(void *dst, unsigned long val, const struct hk_write *w)**
check 8 byte pointer alignment (-EINVAL) and `hk_addr_valid` (-EIO),
writing one `unsigned long` via `hk_write_run(..., w)` when `w` is non
NULL or `hk_write_text` when `w` is NULL.

**transactions (`struct hk_patch_set`):**

`hk_patch_set_init`, `hk_patch_set_writer`, `hk_patch_set_release`,
`hk_patch_prepare`, `hk_patch_commit`, `hk_patch_commit_by`,
`hk_patch_rollback`, `hk_patch_rollback_by`, `hk_patch_set_count`.

`hk_patch_prepare` checks translation, reads `len` (up to `HK_PATCH_INSNS_MAX * 4`
bytes, 4 byte aligned) through `copy_from_kernel_nofault`, stores bytes
into `hook->orig` and computes `hook->checksum`. `hk_patch_commit_by` re
reads every site before writing (-EAGAIN if changed, -EFAULT if unreadable,
-EINVAL if unprepared) and rolls back sites already written in the batch if
a later write fails.

## Function hook

unified wrapper over `inline`, `kprobe`, and `kretprobe`, supporting
explicit mode selection or inspected `AUTO` selection and fallback.

```c
enum hk_hook_mode {
	HK_HOOK_NONE = 0,
	HK_HOOK_INLINE,
	HK_HOOK_KPROBE,
	HK_HOOK_KRETPROBE,
	HK_HOOK_AUTO,
};

enum hk_hook_state {
	HK_HOOK_IDLE = 0,
	HK_HOOK_PREPARED,
	HK_HOOK_LIVE,
	HK_HOOK_DISABLED,
	HK_HOOK_PENDING,
};

#define HK_HOOK_F_ALLOW_PAC		(1U << 0)
#define HK_HOOK_F_NO_FOLLOW		(1U << 1)
#define HK_HOOK_F_HAS_KCFI		(1U << 2)
#define HK_HOOK_F_AUTO_KCFI		(1U << 3)
#define HK_HOOK_F_TASK_GUARD		(1U << 4)
#define HK_HOOK_F_CALLER_GUARD		(1U << 5)
#define HK_HOOK_F_NO_GUARD		(1U << 6)
#define HK_HOOK_F_PIN_MOD		(1U << 7)
#define HK_HOOK_F_FALLBACK		(1U << 8)
#define HK_HOOK_F_NO_FALLBACK		(1U << 9)
#define HK_HOOK_F_NOSAFE_ENTRY		(1U << 10)
#define HK_HOOK_F_NOSAFE_WRITE		(1U << 11)
#define HK_HOOK_F_NOSAFE_PROBE		(1U << 12)
#define HK_HOOK_F_NOSAFE		(HK_HOOK_F_NOSAFE_ENTRY | \
					 HK_HOOK_F_NOSAFE_WRITE | \
					 HK_HOOK_F_NOSAFE_PROBE | \
					 HK_HOOK_F_ALLOW_PAC)
```

policy flags:

	HK_HOOK_F_ALLOW_PAC     allow PAC C wrapper in the 20 byte inline fallback
	HK_HOOK_F_NO_FOLLOW     patch symbol address directly without following b thunks
	HK_HOOK_F_HAS_KCFI      emit explicit cfg->kcfi_id into inline trampoline
	HK_HOOK_F_AUTO_KCFI     copy *(u32 *)(repl - 4) into inline trampoline
	HK_HOOK_F_TASK_GUARD    kprobe default: xarray per task guard, clear with hk_hook_leave
	HK_HOOK_F_CALLER_GUARD  kprobe: pass through calls returning into THIS_MODULE
	HK_HOOK_F_NO_GUARD      kprobe: disable reentrancy guard
	HK_HOOK_F_PIN_MOD       kprobe: hold THIS_MODULE ref across redirected calls via kretprobe
	HK_HOOK_F_FALLBACK      try remaining order[] candidates if primary/pick mode fails
	HK_HOOK_F_NO_FALLBACK   stop after the primary or pick mode without fallback
	HK_HOOK_F_NOSAFE_ENTRY  bypass inline entry heuristic checks (short, pac, block_map, thunk)
	HK_HOOK_F_NOSAFE_WRITE  bypass read only page table write prediction on route pick
	HK_HOOK_F_NOSAFE_PROBE  bypass kprobe blacklist and ftrace pre gates
	HK_HOOK_F_NOSAFE        combine NOSAFE_ENTRY, NOSAFE_WRITE, NOSAFE_PROBE and ALLOW_PAC

at most one of `TASK_GUARD`, `CALLER_GUARD` and `NO_GUARD` may be set
(-EINVAL). when `mode` is explicitly `HK_HOOK_INLINE`, `pre`, `ret` and
`entry` must be NULL (-EINVAL). when explicitly `HK_HOOK_KPROBE`, `ret`,
`entry`, `decide`, `stub` and `stub_name` must be NULL (-EINVAL).

in `HK_HOOK_AUTO` (`mode == 0` defaults to `HK_HOOK_AUTO`), if `pick` is
non NULL it chooses the primary mode from `const struct hk_inspect_info *`
and `order[]` candidates run only when `HK_HOOK_F_FALLBACK` is set. when
`pick` is NULL, `order[]` defaults to `{ HK_HOOK_INLINE, HK_HOOK_KPROBE }`
filtered by `hk_inspect` eligibility.

```c
typedef int (*hk_hook_pick_fn)(const struct hk_inspect_info *info,
			       enum hk_hook_mode *out, void *arg);

struct hk_hook_cfg {
	u32 size;
	u32 flags;
	const char *name;
	unsigned long addr;

	void *repl;
	const char *repl_name;
	void *stub;
	const char *stub_name;
	int (*decide)(struct hk_inline_regs *regs, void *arg);
	void *arg;

	kprobe_pre_handler_t pre;
	kretprobe_handler_t entry;
	kretprobe_handler_t ret;
	size_t data_size;
	int maxactive;

	void **orig_out;
	void (*on_orig)(unsigned long orig, void *arg);
	void *orig_arg;

	enum hk_hook_mode mode;
	enum hk_hook_mode order[4];
	hk_hook_pick_fn pick;
	void *pick_arg;

	hk_probe_adjust_fn adjust;
	void *adjust_arg;
	enum hk_inline_ret_mode ret_mode;
	const struct hk_write *write;
	u32 kcfi_id;
};

#define HK_HOOK_CFG_INIT { .size = sizeof(struct hk_hook_cfg) }
```

**int hk_hook_prepare(struct hk_hook \*h, const struct hk_hook_cfg \*cfg)**
and **int hk_hook_enable(struct hk_hook \*h)**

two stage install. `prepare` resolves target and replacement, builds the
candidate list, allocates any trampoline (`inline`) or applies `adjust`
(`kprobe`), sets `h->mode`, `h->addr`, `h->landed` and `h->orig`, tracks
`h`, and **publishes** `*cfg->orig_out` and invokes `cfg->on_orig` (with
`smp_wmb()`) before `enable` modifies kernel text or arms breakpoints.
`enable` patches the entry (`-EAGAIN` if inline entry bytes changed since
prepare) or registers probes and moves `h->state` to `HK_HOOK_LIVE`.
`adjust` and `on_orig` callbacks must not synchronously invoke lifecycle APIs
on the hook subsystem.

**int hk_hook_install(struct hk_hook \*h, const struct hk_hook_cfg \*cfg)**

combines `prepare` and `enable`, trying fallback candidates on failure when
configured. failed rollback leaves `h` tracked in `HK_HOOK_PENDING` and
stops fallback; keep `h` alive for `remove` or exit retry.

**int hk_hook_disable(struct hk_hook \*h)**,
**int hk_hook_free(struct hk_hook \*h)** and
**int hk_hook_remove(struct hk_hook \*h)**

`disable` restores patched text or removes probes (and drains pinned calls
up to `100` ms on `HK_HOOK_F_PIN_MOD`, returning `-EBUSY` if busy), leaving
state `HK_HOOK_DISABLED` or `HK_HOOK_PENDING` on failure. `free` refuses
both `HK_HOOK_LIVE` and `HK_HOOK_PENDING` hooks (`-EBUSY`, emitting
`HK_NOTICE_FREE_BEFORE_DISABLE`); pending hooks must be disabled or removed
before freeing. it waits RCU tasks when needed and releases resources
(`HK_HOOK_IDLE`). `remove` runs `disable` then `free`.

**bool hk_hook_enter(struct hk_hook \*h)**,
**void hk_hook_leave(struct hk_hook \*h)**,
**unsigned int hk_hook_pending(void)** and
**unsigned int hk_hook_inflight(void)**

`hk_hook_enter` marks `current` on a live kprobe replacement using the task
guard, returning true only for a new mark. use it to bypass redirection
on a direct call to the original entry, pairing a successful enter with
`hk_hook_leave`. redirected calls are already marked by the pre handler.
`hk_hook_leave` clears that mark. both skip inline, pre handler probes,
`CALLER_GUARD` and `NO_GUARD` (`enter` returns false). `hk_hook_pending`
counts tracked hooks in `HK_HOOK_LIVE` or `HK_HOOK_PENDING` state, and
`hk_hook_inflight` counts calls currently inside `PIN_MOD` replacements.

```c
static struct hk_hook g_hook;
static long (*orig_fn)(int a);

static __nocfi long my_fn(int a)
{
	long ret = HK_CALL_AS(long, orig_fn, a);

	hk_hook_leave(&g_hook);
	return ret;
}

struct hk_hook_cfg cfg = HK_HOOK_CFG_INIT;
cfg.name = "target_sym";
cfg.repl = my_fn;
cfg.orig_out = (void **)&orig_fn;
cfg.flags = HK_HOOK_F_TASK_GUARD | HK_HOOK_F_FALLBACK;
cfg.adjust = hk_kprobe_adjust_pad;
hk_hook_install(&g_hook, &cfg);
```

## Inline hook

the low level instruction relocation engine behind `HK_HOOK_INLINE`.

**int hk_inline_prepare(struct hk_inline \*h, const struct hk_inline_cfg \*cfg)**,
**int hk_inline_enable(struct hk_inline \*h)** and
**int hk_inline_install(struct hk_inline \*h, const struct hk_inline_cfg \*cfg)**

prefer a 4 byte single instruction `B` to a nearby executable trampoline
when the patch site is in branch range and one instruction can be
relocated. this path preserves the entry BTI pad, handles PAC and
Dynamic-SCS prologues, and supports short functions without a 20 byte
entry window. `h->addr` is the actual patch site (possibly entry + 4) and
`h->window` is 4. when this path is unavailable, automatically try the
20 byte fallback (`HK_INLINE_PATCH_LEN`, 5 instructions):
`bti jc; ldr x17, #8; ret x17; .quad tramp`, relocating the saved window
into the trampoline (`h->window` is 20).

`cfg` accepts target symbol (`sym`) or `addr`, and **exactly one**
replacement shape: wrapper (`wrapper_sym` / `wrapper_addr`), custom asm
stub (`stub_sym` / `stub_addr`), or built in decide filter (`decide`).

the `decide` form invokes `hk_inline_decide_stub`, passing saved
`x[0..7]`, `x8`, `lr` and `sp` in `struct hk_inline_regs` plus `cfg->arg`.
returning `0` reloads the (possibly edited) registers and jumps to
`h->orig`; returning non zero returns `regs->x[0]` directly to the caller
with original `lr` and `sp`.

without `HK_INLINE_F_ALLOW_PAC`, the 20 byte fallback refuses a C wrapper
target with `paciasp` or `pacibsp` (`-EOPNOTSUPP`) because the wrapper frame
differs from the target frame. the single instruction path handles PAC
without this flag. `HK_INLINE_F_NO_FOLLOW` disables following branch
chains. `HK_INLINE_F_HAS_KCFI` and `HK_INLINE_F_AUTO_KCFI` populate the
KCFI type hash word inside the trampoline. `write` overrides the default
text patch route.

```c
enum hk_inline_ret_mode {
	HK_INLINE_RET_DEFAULT = 0,	/* same as HK_INLINE_RET_X17 */
	HK_INLINE_RET_X17,		/* ret x17 without modifying kernel ptes */
	HK_INLINE_BR_GUARD,		/* clear PTE_GP when non contiguous and use br x17 */
	HK_INLINE_BR_X17,		/* raw br x17 without modifying ptes */
};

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
```

20 byte fallback trampoline layout (compact path offsets vary):

```
wrapper form:                       stub or decide form:
+0x00  bti jc                       +0x00  bti jc
+0x04  ldr x17, #8                  +0x04  ldr x17, #12   (&h->ctx)
+0x08  ret x17                      +0x08  ldr x16, #12   (stub target)
+0x0c  target low                   +0x0c  br x16
+0x10  target high                  +0x10  ctx low
+0x14  kcfi_id or nop               +0x14  ctx high
+0x18  bti jc         (h->orig)     +0x18  target low
+0x1c  relocated instructions       +0x1c  target high
+...   ldr x17 + ret/br target+20   +0x20  kcfi_id or nop
                                    +0x24  bti jc         (h->orig)
                                    +0x28  relocated instructions
                                    +...   ldr x17 + ret/br target+20
```

`HK_INLINE_BR_GUARD` clears `PTE_GP` on single 4K entries (recorded in
`guard` / `guard_count`, up to `HK_INLINE_GUARD_MAX` pages), refuses
`PTE_CONT` or block entries and falls back to `ret x17` (`use_br_x17`
records the actual choice).

**int hk_inline_disable(struct hk_inline \*h)**,
**void hk_inline_free(struct hk_inline \*h)** and
**int hk_inline_remove(struct hk_inline \*h)**

`disable` restores original entry bytes and releases window ownership,
keeping the trampoline alive (-EIO leaves hook and window held). `free`
releases trampoline memory and restores `PTE_GP` guards (refusing live
hooks with `HK_NOTICE_FREE_BEFORE_DISABLE`). `remove` performs `disable`,
`hk_wait_tasks_rcu` and `free`, parking failed restores so
`hk_inline_pending` counts them for `hk_inline_exit`.

**int hk_inline_analyze(const char \*sym, unsigned long addr, bool follow, bool check_collide, struct hk_inline_plan \*out)**

dry run relocator analysis filling `struct hk_inline_plan` (`addr`,
`target`, `hops`, `insns`, `entry_flags`, `pad_count`, `relo_words`,
`collide_addr`, `state`, `reason`). allocates no exec memory and writes
nothing. returns 0 on valid `out` and target argument, -EINVAL on NULL,
or -EOPNOTSUPP if inline is disabled via `HK_NO_INLINE`.

## Slot replacement

tracked 8 byte pointer replacement for syscall tables and function pointer
tables (`file_operations`, `proto_ops`, vtables).

**int hk_slot_hook(void \*\*slot, void \*repl, void \*\*orig_out, const struct hk_write \*w)**

validates `hk_slot_addr_ok(slot)` and non NULL `repl` (-EINVAL), allocates
tracking node (-ENOMEM), checks active and broken lists under lock (-EEXIST
or -EBUSY), reads original word via `copy_from_kernel_nofault` (-EFAULT),
reserves the slot entry under lock, drops the lock, **pre publishes**
`*orig_out` with `smp_wmb()` before storing `repl` via `hk_patch_write_by`,
and reads back `slot` to verify the write (-EIO). on write or verify error,
restores `*orig_out` and removes the reservation cleanly.

**int hk_slot_remove(void \*\*slot, const struct hk_write \*w)**

restores the recorded original pointer (using the `w` saved at hook time
if NULL). returns -ENOENT if absent, -EBUSY if already unhooking, or -EIO
on failed write/verify (moving the entry to a broken list counted by
`hk_slot_pending` so later `hk_slot_remove` or `hk_slot_exit` retries still
find it).

**int hk_slot_hook_batch(struct hk_slot_item \*items, size_t count, u32 flags, const struct hk_write \*w)** and
**int hk_slot_remove_batch(struct hk_slot_item \*items, size_t count, const struct hk_write \*w)**

apply multiple slots, recording per item errnos in `items[i].err` and
returning the first error. passing `HK_SLOT_F_ATOMIC_ROLLBACK` in
`hk_slot_hook_batch` rolls back all prior items in reverse order on failure.

## Kprobe

kprobe is the entry for a target other cores can execute during
installation, an ftrace patch site (`HK_INLINE_PATCHSITE`), or an entry
whose window the relocator refuses (`HK_INLINE_UNSUPPORTED`). `register_kprobe`
arms its breakpoint under `text_mutex` and `cpus_read_lock`.

**int hk_kprobe_install(struct hk_kprobe \*h, const char \*sym, kprobe_pre_handler_t pre)** and
**int hk_kprobe_install_at(struct hk_kprobe \*h, unsigned long addr, kprobe_pre_handler_t pre)**

register a probe on symbol or text address (`adjust` and `arg` on
`struct hk_kprobe` are read before install). `h->orig` holds the requested
address and `h->kp.addr` holds the landed address. missing kernel exports
return -ENODATA; bad gates return the kernel errno (-EINVAL, -ENOENT);
tracking node allocation failure returns -ENOMEM.

**int hk_kprobe_adjust_pad(unsigned long addr, void \*arg, unsigned long \*out)**

preset `hk_probe_adjust_fn` that walks up to 3 `bti` / `paciasp` /
`pacibsp` pads (`hk_insn_is_pad`) so breakpoints sit on the first body word
before frame setup (-EOPNOTSUPP if 4 consecutive pads appear, -EFAULT if
unreadable). `hk_pac_strip` clears PAC signature bits (`hint #7`) from `x30`
before parking or redirecting `pc`.

**void hk_kprobe_probe_gates(unsigned long addr, const char \*sym, u32 \*gates_out, enum hk_kprobe_state \*state_out, const char \*\*reason_out)**

asks every `register_kprobe` address gate non destructively and populates
non short circuit `HK_KP_F_*` flags (`KERNEL_TEXT`, `MODULE_TEXT`,
`CFI_PREFIX`, `BLACKLISTED`, `FTRACE`, `UNALIGNED`, `NOT_KERNEL`) plus
summary state (`HK_KPROBE_UNRESOLVED`, `UNSUPPORTED`, `BLACKLISTED`,
`PATCHSITE`, `OK`) and static reason string.

**handler helpers:**

`hk_regs_arg(regs, n)`, `hk_regs_set_arg(regs, n, v)`,
`hk_regs_ret(regs)`, `hk_regs_set_ret(regs, v)`, `hk_regs_ip(regs)`,
`hk_regs_lr(regs)`, `hk_regs_skip(p, regs)` (refuses pad and
`hk_insn_is_frame` words with -EOPNOTSUPP), `hk_regs_return(regs)`
(strips PAC on `LR` and parks `pc` on `LR`), and `hk_regs_redirect(regs, fn)`
(strips PAC on `LR` and redirects `pc` to `fn`). handlers calling
`hk_regs_skip`, `hk_regs_return` or `hk_regs_redirect` return 1.

**int hk_kprobe_remove(struct hk_kprobe \*h)**,
**void hk_kprobe_exit(void)**,
**unsigned int hk_kprobe_pending(void)**,
**int hk_kprobe_clear_blacklist(void)** and
**void hk_kprobe_restore_blacklist(void)**

manage probe teardown and optional `kprobe_blacklist` clearing/restoring.

## Kretprobe

**int hk_kretprobe_install(struct hk_kretprobe \*h, const char \*sym, kretprobe_handler_t handler)**,
**hk_kretprobe_install_ex**, **hk_kretprobe_install_at**,
**hk_kretprobe_install_ex_at**, **hk_kretprobe_remove**,
**hk_kretprobe_exit**, **hk_kretprobe_pending**

register return probes (`_ex` pairs an entry handler with `data_size` per
instance `ri->data`). targets must be function entries (`kprobe_on_func_entry`,
so a landing pad cannot be skipped with `adjust`) and must return so
`maxactive` instances do not leak. `h->rp.maxactive` may be set before
install.

## Signal hook

monitors signal frame setup via kprobe and invokes callbacks for matching
non overlapping `[start, end)` PC ranges.

**int hk_signal_add(struct hk_signal_rule \*rule, const struct hk_signal_rule_cfg \*cfg)** and
**int hk_signal_remove(struct hk_signal_rule \*rule)**

manage caller owned `struct hk_signal_rule` entries. both `start` and
`end` must pass `hk_insn_addr_ok` with `end > start` (-EINVAL); already
active handles return -EALREADY; overlapping ranges return -EEXIST; missing
handle on remove returns -ENOENT.

**int hk_signal_inspect(const char \*sym, unsigned long addr, struct hk_signal_info \*out)**,
**int hk_signal_install(const struct hk_signal_cfg \*cfg)** and
**int hk_signal_uninstall(void)**

`hk_signal_install` arms the kprobe on `cfg->target_addr` or
`cfg->target_sym` (default `"setup_rt_frame"` when `cfg` is NULL or sym is
NULL), extracting `signal` from `sig_arg` (default 0) and interrupted
`struct pt_regs *` from `regs_arg` when `regs_arg_set` is true (default 3).
`cfg->adjust` accepts `hk_kprobe_adjust_pad`. callbacks run in atomic
kprobe context (must not sleep, at most 8 matching rules fire per signal)
with `struct hk_signal_ctx *` where editing `ctx->regs` modifies the
signal return context. removal (`hk_signal_remove` / `hk_sighook_del`) is
non-blocking and safe from the callback itself; callbacks already in flight
may still use `priv` or callback code after removal returns. callers releasing
`priv` or unloading callback code must wait for an RCU grace period with
`synchronize_rcu()`; `hk_sighook_exit()` also waits before returning.
`hk_signal_exit` removes the probe and drops all rules; `hk_signal_pending`
reports whether the probe remains armed.

## CFI bypass

selective forward edge CFI and UBSAN failure handler patching.

```c
#define HK_CFI_F_REPORT_FAIL		(1U << 0)
#define HK_CFI_F_FAILURE_HANDLER	(1U << 1)
#define HK_CFI_F_CHECK_FAIL		(1U << 2)
#define HK_CFI_F_UBSAN_ABORT		(1U << 3)
#define HK_CFI_F_UBSAN_FAIL		(1U << 4)
#define HK_CFI_F_SLOWPATH		(1U << 5)
#define HK_CFI_F_SLOWPATH_DIAG		(1U << 6)
#define HK_CFI_F_SLOWPATH_UNDERSCORE	(1U << 7)
#define HK_CFI_F_ALL			0xFFU
```

**int hk_cfi_inspect(struct hk_cfi_report \*out)** inspects built in CFI
symbols without modifying text. **int hk_cfi_patch(const struct hk_cfi_cfg \*cfg)**
patches selected built in targets (`targets_mask`, default `HK_CFI_F_ALL`
when 0; pass a non matching bit such as `0x80000000U` to patch custom
`syms`/`addrs` only), writing `mov x0, #1; ret` on `report_cfi_failure`
and `ret` (`0xD65F03C0`) elsewhere, saving original words (up to
`HK_CFI_MAX_SYMS` = 16) and reporting counts via `patched_out` and
`failed_out`. **int hk_cfi_restore(void)**, **void hk_cfi_exit(void)** and
**unsigned int hk_cfi_pending(void)** restore saved instructions cleanly.

## Binder trace

multi instance monitor over `binder_ioctl`, `binder_alloc_copy_user_to_buffer`
and `binder_transaction`, built on `hk_hook`.

**int hk_binder_install(struct hk_binder \*b, const struct hk_binder_cfg \*cfg)**,
**int hk_binder_remove(struct hk_binder \*b)**,
**void hk_binder_exit(void)** and
**unsigned int hk_binder_pending(void)**

`cfg->cb` is mandatory (-EINVAL). optional `cfg->layout` overrides
`binder_transaction_data` offsets (NULL or `layout->use_uapi_default` uses
UAPI offsets). `cfg->mode` defaults to `HK_HOOK_INLINE` when 0 and accepts
`HK_HOOK_INLINE`, `HK_HOOK_KPROBE` or `HK_HOOK_AUTO` (automatically
applying `hk_kprobe_adjust_pad` on probe paths). `HK_BINDER_F_OPTIONAL_TX`
ignores missing `binder_transaction` (-ENOENT / -ENODATA);
`HK_BINDER_F_CFI_BYPASS` applies and rolls back `hk_cfi_patch` across
install/remove; `HK_BINDER_F_ALLOW_PAC` forwards `HK_HOOK_F_ALLOW_PAC`.
payload copy adapts automatically between `copy_from_user_nofault` and
`copy_from_user` based on atomic context. `hk_binder_remove` sets draining,
disables hooks, waits `hk_wait_tasks_rcu` and inflight `active` drain,
and frees hooks. callbacks run on the intercepted Binder paths and must not
synchronously invoke binder lifecycle APIs on the same instance or subsystem.

## LSM hook

optional component built with `HK_LSM=1` (`-DCONFIG_HK_LSM`, links
`lib/hk_lsm.o`). supports pre 6.8 `security_hook_heads` lists and 6.8+
`static_calls_table` slots, with optional runtime `struct hk_lsm_layout`
(e.g. Type_info) injected via **int hk_lsm_init(const struct hk_lsm_layout \*layout)**.

**int hk_lsm_install(struct hk_lsm_hook \*hook, const struct hk_lsm_cfg \*cfg)**

configurable wrapper around **hk_lsm_hook** (`cfg->insert == false`) and
**hk_lsm_insert** (`cfg->insert == true`). supports custom `cfg->write`,
symbol or address target (`target_name` / `target_addr`), head member name
(`head_name`) and slot `offset`. `hk_lsm_hook` publishes `hook->entry`,
`hook->scall` and `hook->original` with `smp_wmb()` before patching slots;
`hk_lsm_insert` allocates a static call slot (requires type layout and
6.8+ static calls table) and enables its static key after updating the call.

**int hk_lsm_remove(struct hk_lsm_hook \*hook)**,
**void hk_lsm_exit(void)** and
**unsigned int hk_lsm_pending(void)**

restore replaced slots / static calls or disable inserted branches, wait
RCU grace period, and untrack `hook`, returning 0 or negative errno
(-EINVAL, -ENOENT, -EFAULT, -EIO).

## Call site probe (xref)

read only scan of ARM64 caller text through `copy_from_kernel_nofault`
identifying `BL` calls (`HK_CALL_STATE_LIVE`), tail `B` jumps
(`HK_CALL_STATE_TAIL`) and absence of direct calls
(`HK_CALL_STATE_NO_DIRECT_CALL` / `HK_CALL_STATE_INLINED`).

**int hk_probe_call_site(struct hk_call_site \*site)**,
**int hk_probe_call_sites(struct hk_call_site \*sites, size_t count)**,
**unsigned long hk_unwrap_trampoline(unsigned long addr)**,
**unsigned long hk_unwrap_trampoline_depth(unsigned long addr, unsigned int max_hops)** and
**bool hk_is_inlined(const struct hk_call_site \*site)**

resolve unset `caller_addr` / `callee_addr` from names, bound scans by
`caller_size`, `caller_end`, `hk_resolve_next` or an unbranched `RET` plus
prologue, unwrap compiler trampolines up to `max_hops` (default 4, max 16),
and report per call offsets up to `HK_SITE_MAX_OFFSETS` (8).
