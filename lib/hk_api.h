// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef LKMHOOK_HK_API_H
#define LKMHOOK_HK_API_H

#include "hk.h"
#include "hk_ksym.h"

#ifndef HK_NO_PATCH
#include "hk_patch.h"
#endif

#ifndef HK_NO_INSPECT
#include "hk_inspect.h"
#endif

#ifndef HK_NO_HOOK
#include "hk_hook.h"
#endif

#ifndef HK_NO_SLOT
#include "hk_slot.h"
#endif

#ifndef HK_NO_SIGNAL
#include "hk_signal.h"
#endif

#ifndef HK_NO_CFI
#include "hk_cfi.h"
#endif

#ifndef HK_NO_BINDER
#include "hk_binder.h"
#endif

#ifdef CONFIG_HK_LSM
#ifndef HK_NO_LSM
#include "hk_lsm.h"
#endif
#endif

#endif
