// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include "hk_ptr.h"
#include "hk_slot.h"

unsigned int hk_ptr_pending(void)
{
	return hk_slot_pending();
}

void hk_ptr_exit(void)
{
	hk_slot_exit();
}

#ifndef HK_NO_COMPAT
int hk_ptr_hook(void **slot, void *replacement, void **orig_out)
{
	return hk_slot_hook(slot, replacement, orig_out, NULL);
}

void hk_ptr_unhook(void **slot)
{
	(void)hk_slot_remove(slot, NULL);
}
#endif
