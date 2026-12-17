// SPDX-FileCopyrightText: 2026 Anton Angelov <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_ATOMIC_H
#define RZ_ATOMIC_H

#include <rz_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/** \file
 *
 * Provides general-purpose atomic primitives, based on top of the following
 * implementation backends (depending on platform/compiler):
 *
 *      1. GCC __atomic builtins (GCC >= 4.9, or any Clang version)
 *      2. GCC __sync builtins (GCC < 4.9, non-Clang)
 *      3. Windows Interlocked* APIs (MSVC)
 *      4. Mutex-based emulation (fallback backend, for any other compiler)
 *
 * Supported atomic operations:
 *
 *      rz_atomic_<T>_init(a, value)
 *      rz_atomic_<T>_fini(a)
 *      rz_atomic_<T>_new(value)
 *      rz_atomic_<T>_free(a)
 *
 *      rz_atomic_<T>_load(a, order)
 *      rz_atomic_<T>_store(a, value, order)
 *      rz_atomic_<T>_exchange(a, value, order)
 *      rz_atomic_<T>_compare_exchange(a, expected, desired, order)
 *
 *      rz_atomic_<T>_fetch_add(a, value, order)    # Fetch operations support only st32 / ut32 / st64 / ut64
 *      rz_atomic_<T>_fetch_sub(a, value, order)
 *      rz_atomic_<T>_fetch_and(a, value, order)
 *      rz_atomic_<T>_fetch_or(a, value, order)
 *      rz_atomic_<T>_fetch_xor(a, value, order)
 *
 * Supported types (T):
 *
 *      bool  (RzAtomicBool)
 *      ptr   (RzAtomicPtr)
 *      st32  (RzAtomicSt32)
 *      ut32  (RzAtomicUt32)
 *      st64  (RzAtomicSt64)
 *      ut64  (RzAtomicUt64)
 *
 * *KNOWN LIMITATION:* since the mutex-fallback backend does not perform real
 * lock-free operations, all atomic primitives defined here should not be used
 * within signal handlers or other non-mutex-safe code sections.
 *
 */

/**
 * Backend selection.
 */
#if (defined(__GNUC__) && (__GNUC__ > 4 || (__GNUC__ == 4 && __GNUC_MINOR__ >= 9))) || defined(__clang__)
#define RZ_ATOMIC_BACKEND_GCC_ATOMIC_ 1
#elif defined(__GNUC__)
#define RZ_ATOMIC_BACKEND_GCC_SYNC_ 1
#elif defined(_MSC_VER)
#define RZ_ATOMIC_BACKEND_MSVC_ 1
#else
#define RZ_ATOMIC_BACKEND_MUTEX_ 1
#endif

/**
 * \brief Memory ordering constraints for an atomic operation.
 *
 * Specifies how atomic operations synchronize memory access visibility and
 * limit instruction reordering across CPU cores. Stricter orderings prevent
 * out-of-order execution and cache commit delays.
 *
 * The enum values are ordered from less strict to stricter - when in doubt, use
 * a stricter memory order constraint.
 *
 * The values are picked to they match the GCC's __atomic builtins memory order
 * enum (which avoids a runtime enum conversion). There are static asserts
 * in `rz_atomic_static_mem_order_check()` confirming the enum values actually
 * match.
 */
typedef enum {
	/**
	 * Guarantees only that the operation itself executes atomically, but allows
	 * both the compiler and the core to freely reorder it with surrounding loads
	 * and stores.
	 */
	RZ_ATOMIC_RELAXED = 0,

	/**
	 * Used only for loads and RMW. Ensures the core first completes this load
	 * operation and processes all pending cache invalidation messages, and only then
	 * executes any subsequent loads or stores.
	 */
	RZ_ATOMIC_ACQUIRE = 2,

	/**
	 * Used only for stores and RMW. Ensures the core first completes all prior loads and
	 * commits all prior buffered stores to coherent cache, and only then commits
	 * this store.
	 */
	RZ_ATOMIC_RELEASE = 3,

	/**
	 * Used only for RMW operations. Combines both `RZ_ATOMIC_ACQUIRE` and
	 * `RZ_ATOMIC_RELEASE`.
	 */
	RZ_ATOMIC_ACQ_REL = 4,

	/**
	 * Applies `RZ_ATOMIC_ACQ_REL`, plus a single global order across all cores which
	 * guarantees the observed execution order of all `RZ_ATOMIC_SEQ_CST` operations.
	 */
	RZ_ATOMIC_SEQ_CST = 5,
} RzAtomicMemOrder;

#undef RZ_ATOMIC_ORDER_VALUE_

/**
 * Symbolic names for each atomic type, used for template instantiation.
 */
#define RZ_ATOMIC_TYPE_ID_BOOL_ 1
#define RZ_ATOMIC_TYPE_ID_ST32_ 2
#define RZ_ATOMIC_TYPE_ID_UT32_ 3
#define RZ_ATOMIC_TYPE_ID_ST64_ 4
#define RZ_ATOMIC_TYPE_ID_UT64_ 5
#define RZ_ATOMIC_TYPE_ID_PTR_  6

#define ATOMIC_TYPE RZ_ATOMIC_TYPE_ID_BOOL_
#include <rz_util/atomic_tpl.h>
#undef ATOMIC_TYPE

#define ATOMIC_TYPE RZ_ATOMIC_TYPE_ID_ST32_
#include <rz_util/atomic_tpl.h>
#undef ATOMIC_TYPE

#define ATOMIC_TYPE RZ_ATOMIC_TYPE_ID_UT32_
#include <rz_util/atomic_tpl.h>
#undef ATOMIC_TYPE

#define ATOMIC_TYPE RZ_ATOMIC_TYPE_ID_ST64_
#include <rz_util/atomic_tpl.h>
#undef ATOMIC_TYPE

#define ATOMIC_TYPE RZ_ATOMIC_TYPE_ID_UT64_
#include <rz_util/atomic_tpl.h>
#undef ATOMIC_TYPE

#define ATOMIC_TYPE RZ_ATOMIC_TYPE_ID_PTR_
#include <rz_util/atomic_tpl.h>
#undef ATOMIC_TYPE

/**
 * Preprocessor macro cleanup.
 */
#undef Atomic_
#undef ATOMIC_PUBTYPE
#undef ATOMIC_CTYPE
#undef ATOMIC_HAS_ARITH
#undef ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC
#undef ATOMIC_BACKEND_EFFECTIVE_GCC_SYNC
#undef ATOMIC_BACKEND_EFFECTIVE_MSVC
#undef ATOMIC_BACKEND_EFFECTIVE_MUTEX

#ifdef __cplusplus
}
#endif

#endif
