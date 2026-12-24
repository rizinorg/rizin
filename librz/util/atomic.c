// SPDX-FileCopyrightText: 2026 Anton Angelov <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 *
 * Implementation of the rz_atomic_* operations (see rz_util/rz_atomic.h).
 *
 */

#include <rz_util/rz_atomic.h>
#include <rz_util/rz_assert.h>
#include <stdlib.h>

#if defined(RZ_ATOMIC_BACKEND_MSVC_)
#include <rz_windows.h>
#include <intrin.h>
#endif

#if defined(RZ_ATOMIC_BACKEND_GCC_ATOMIC_)
/**
 * RzAtomicMemOrder's values are deliberately hand-mapped to match the
 * GCC __atomic builtin enums. This function does a static check to confirm
 * they actually match.
 */
static inline void rz_atomic_static_mem_order_check(void) {
	RZ_STATIC_ASSERT((int)RZ_ATOMIC_RELAXED == __ATOMIC_RELAXED);
	RZ_STATIC_ASSERT((int)RZ_ATOMIC_ACQUIRE == __ATOMIC_ACQUIRE);
	RZ_STATIC_ASSERT((int)RZ_ATOMIC_RELEASE == __ATOMIC_RELEASE);
	RZ_STATIC_ASSERT((int)RZ_ATOMIC_ACQ_REL == __ATOMIC_ACQ_REL);
	RZ_STATIC_ASSERT((int)RZ_ATOMIC_SEQ_CST == __ATOMIC_SEQ_CST);
}

/**
 * GCC __atomic builtins allow specifying different memory orders for success
 * and fail paths for CAS, while the `rz_atomic_*` API doesn't. So here we
 * derive the fail path order from the success path.
 *
 * If more precise ordering is required at any point, it will require adding
 * an additional compare_exchange API function taking both memory orders.
 */
static int derive_gcc_atomic_cas_fail_order(int succ_order) {
	switch (succ_order) {
	case RZ_ATOMIC_ACQ_REL:
		return RZ_ATOMIC_ACQUIRE;
	case RZ_ATOMIC_RELEASE:
		return RZ_ATOMIC_RELAXED;
	default:
		return succ_order;
	}
}
#endif

/**
 * The struct typedefs were already emitted by rz_util/rz_atomic.h above;
 * skip re-emitting them on each of the 6 inclusions below.
 */
#define ATOMIC_SKIP_TYPEDEF 1

#define ATOMIC_TYPE RZ_ATOMIC_TYPE_ID_BOOL_
#include <rz_util/atomic_tpl.h>
#include "atomic_tpl.c"
#undef ATOMIC_TYPE

#define ATOMIC_TYPE RZ_ATOMIC_TYPE_ID_ST32_
#include <rz_util/atomic_tpl.h>
#include "atomic_tpl.c"
#undef ATOMIC_TYPE

#define ATOMIC_TYPE RZ_ATOMIC_TYPE_ID_UT32_
#include <rz_util/atomic_tpl.h>
#include "atomic_tpl.c"
#undef ATOMIC_TYPE

#define ATOMIC_TYPE RZ_ATOMIC_TYPE_ID_ST64_
#include <rz_util/atomic_tpl.h>
#include "atomic_tpl.c"
#undef ATOMIC_TYPE

#define ATOMIC_TYPE RZ_ATOMIC_TYPE_ID_UT64_
#include <rz_util/atomic_tpl.h>
#include "atomic_tpl.c"
#undef ATOMIC_TYPE

#define ATOMIC_TYPE RZ_ATOMIC_TYPE_ID_PTR_
#include <rz_util/atomic_tpl.h>
#include "atomic_tpl.c"
#undef ATOMIC_TYPE
