// SPDX-FileCopyrightText: 2026 <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util/rz_alloc_i.h>

static RZ_ALLOC_TH_LOCAL RzAlloc *rz_alloc_ambient_allocator = NULL;

RZ_API void rz_alloc_select_begin(RzAlloc *alloc) {
	if (RZ_UNLIKELY(!alloc)) {
		RZ_LOG_WARN("rz_alloc_select_begin: selecting NULL is not valid; use RZ_ALLOC_SELECT_END() to clear a selection\n");
		return;
	}
	if (RZ_UNLIKELY(rz_alloc_ambient_allocator)) {
		RZ_LOG_WARN("rz_alloc_select_begin: overwriting already-selected allocator %p with %p (missing RZ_ALLOC_SELECT_END()?)\n",
			rz_alloc_ambient_allocator, alloc);
	}
	rz_alloc_ambient_allocator = alloc;
}

RZ_API void rz_alloc_select_end(RzAlloc *alloc) {
	if (RZ_UNLIKELY(rz_alloc_ambient_allocator != alloc)) {
		RZ_LOG_WARN("rz_alloc_select_end: expected selected allocator %p, got %p (mismatched RZ_ALLOC_SELECT_BEGIN()/_END()?)\n",
			alloc, rz_alloc_ambient_allocator);
	}
	rz_alloc_ambient_allocator = NULL;
}

RZ_API RzAlloc *rz_alloc_selected_get(void) {
	return rz_alloc_ambient_allocator ? rz_alloc_ambient_allocator : rz_alloc_stdlib_allocator();
}
