# HooKern, a hook library whose parts a consumer compiles in by choice.
#
# DEPS_LIB_OBJS below is everything, which is what a consumer that wants the whole
# library links. a consumer that wants less links the core plus the groups it uses,
# and passes -DHK_NO_<GROUP> for every group it leaves out, which turns the calls
# the core makes into them into nothing. the groups are:
#
#   core            lib/hk.o lib/hk_ksym.o
#   patch           lib/hk_patch.o lib/hk_flush.o
#   inspect         lib/hk_inspect.o
#   hook            lib/hk_hook.o (orchestrates inline, kprobe, kretprobe, inspect)
#   kprobe          lib/hk_kprobe.o
#   kretprobe       lib/hk_kretprobe.o
#   inline          lib/hk_inline.o lib/hk_inline_stub.o and patch
#   slot            lib/hk_slot.o and patch (compat ptr: lib/hk_ptr.o)
#   signal          lib/hk_signal.o and kprobe (compat sighook: lib/hk_sighook.o)
#   cfi             lib/hk_cfi.o and patch
#   lsm             lib/hk_lsm.o and patch
#   binder          lib/hk_binder.o and hook
#   redir           lib/hk_redir.o, kprobe and kretprobe, and inline with patch
#
# compilation flags: HK_NO_COMPAT (hides legacy wrappers), HK_NO_PATCH,
# HK_NO_KPROBE, HK_NO_KRETPROBE, HK_NO_INLINE, HK_NO_PTR, HK_NO_SLOT,
# HK_NO_SIGHOOK, HK_NO_SIGNAL, HK_NO_REDIR, HK_NO_INSPECT, HK_NO_HOOK,
# HK_NO_XREF, HK_NO_CFI, HK_NO_LSM, HK_NO_BINDER.
DEPS_LIB_NAME := HooKern
DEPS_LIB_OBJS := lib/hk.o lib/hk_ksym.o lib/hk_patch.o lib/hk_flush.o \
	lib/hk_ptr.o lib/hk_slot.o lib/hk_inline.o lib/hk_inline_stub.o \
	lib/hk_kprobe.o lib/hk_redir.o lib/hk_kretprobe.o lib/hk_inspect.o \
	lib/hk_hook.o lib/hk_sighook.o lib/hk_signal.o lib/hk_cfi.o \
	lib/hk_binder.o lib/hk_lsm.o lib/hk_xref.o
DEPS_LIB_INCS := lib
DEPS_LIB_DEPS := KallRecon
