// SPDX-FileCopyrightText: 2026 Anton Angelov <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 *
 * Private template, included multiple times (with a different `ATOMIC_TYPE`
 * defined before each inclusion) to generate the public opaque struct and
 * API declarations for every RzAtomic* type from one source of truth.
 *
 */

#ifndef ATOMIC_TYPE
#error ATOMIC_TYPE should be defined before including this file
#endif

#undef Atomic_
#undef ATOMIC_PUBTYPE
#undef ATOMIC_CTYPE
#undef ATOMIC_HAS_ARITH

#if ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_BOOL_
#define Atomic_(name)    rz_atomic_bool_##name
#define ATOMIC_PUBTYPE   RzAtomicBool
#define ATOMIC_CTYPE     bool
#define ATOMIC_HAS_ARITH 0
#elif ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_ST32_
#define Atomic_(name)    rz_atomic_st32_##name
#define ATOMIC_PUBTYPE   RzAtomicSt32
#define ATOMIC_CTYPE     st32
#define ATOMIC_HAS_ARITH 1
#elif ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_UT32_
#define Atomic_(name)    rz_atomic_ut32_##name
#define ATOMIC_PUBTYPE   RzAtomicUt32
#define ATOMIC_CTYPE     ut32
#define ATOMIC_HAS_ARITH 1
#elif ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_ST64_
#define Atomic_(name)    rz_atomic_st64_##name
#define ATOMIC_PUBTYPE   RzAtomicSt64
#define ATOMIC_CTYPE     st64
#define ATOMIC_HAS_ARITH 1
#elif ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_UT64_
#define Atomic_(name)    rz_atomic_ut64_##name
#define ATOMIC_PUBTYPE   RzAtomicUt64
#define ATOMIC_CTYPE     ut64
#define ATOMIC_HAS_ARITH 1
#elif ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_PTR_
#define Atomic_(name)    rz_atomic_ptr_##name
#define ATOMIC_PUBTYPE   RzAtomicPtr
#define ATOMIC_CTYPE     void *
#define ATOMIC_HAS_ARITH 0
#else
#error Unknown ATOMIC_TYPE
#endif

/**
 * Fallback to mutex-based emulation backend for `st64` / `ut64` atomic types
 * on non 64-bit platforms.
 */
#undef ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC
#undef ATOMIC_BACKEND_EFFECTIVE_GCC_SYNC
#undef ATOMIC_BACKEND_EFFECTIVE_MSVC
#undef ATOMIC_BACKEND_EFFECTIVE_MUTEX
#if (ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_ST64_ || ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_UT64_) && !(RZ_SYS_BITS & RZ_SYS_BITS_64)
#define ATOMIC_BACKEND_EFFECTIVE_MUTEX 1
#elif defined(RZ_ATOMIC_BACKEND_GCC_ATOMIC_)
#define ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC 1
#elif defined(RZ_ATOMIC_BACKEND_GCC_SYNC_)
#define ATOMIC_BACKEND_EFFECTIVE_GCC_SYNC 1
#elif defined(RZ_ATOMIC_BACKEND_MSVC_)
#define ATOMIC_BACKEND_EFFECTIVE_MSVC 1
#else
#define ATOMIC_BACKEND_EFFECTIVE_MUTEX 1
#endif

#if defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX) && !__WINDOWS__
#include <pthread.h>
#endif

#ifndef ATOMIC_SKIP_TYPEDEF
/**
 * \brief The public type for this atomic value.
 */
typedef struct {
#if defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX)
	ATOMIC_CTYPE value;
#if __WINDOWS__
	/* Reserves enough bytes for a Windows SRWLOCK */
	RZ_ALIGNED(16)
	unsigned char mtx[16];
#else
	pthread_mutex_t mtx;
#endif
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MSVC) && ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_BOOL_
	/* For Windows we need at least 32-bit storage for bools. */
	ut32 storage;
#else
	ATOMIC_CTYPE storage;
#endif
} ATOMIC_PUBTYPE;
#endif

/**
 * Define `RZ_ATOMIC_<T>_INIT(v)` static initializers.
 */
#if ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_BOOL_
#undef RZ_ATOMIC_BOOL_INIT
#if defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX) && !__WINDOWS__
#define RZ_ATOMIC_BOOL_INIT(v) { .value = (v), .mtx = PTHREAD_MUTEX_INITIALIZER }
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX)
#define RZ_ATOMIC_BOOL_INIT(v) { .value = (v) }
#else
#define RZ_ATOMIC_BOOL_INIT(v) { .storage = (v) }
#endif
#elif ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_ST32_
#undef RZ_ATOMIC_ST32_INIT
#if defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX) && !__WINDOWS__
#define RZ_ATOMIC_ST32_INIT(v) { .value = (v), .mtx = PTHREAD_MUTEX_INITIALIZER }
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX)
#define RZ_ATOMIC_ST32_INIT(v) { .value = (v) }
#else
#define RZ_ATOMIC_ST32_INIT(v) { .storage = (v) }
#endif
#elif ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_UT32_
#undef RZ_ATOMIC_UT32_INIT
#if defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX) && !__WINDOWS__
#define RZ_ATOMIC_UT32_INIT(v) { .value = (v), .mtx = PTHREAD_MUTEX_INITIALIZER }
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX)
#define RZ_ATOMIC_UT32_INIT(v) { .value = (v) }
#else
#define RZ_ATOMIC_UT32_INIT(v) { .storage = (v) }
#endif
#elif ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_ST64_
#undef RZ_ATOMIC_ST64_INIT
#if defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX) && !__WINDOWS__
#define RZ_ATOMIC_ST64_INIT(v) { .value = (v), .mtx = PTHREAD_MUTEX_INITIALIZER }
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX)
#define RZ_ATOMIC_ST64_INIT(v) { .value = (v) }
#else
#define RZ_ATOMIC_ST64_INIT(v) { .storage = (v) }
#endif
#elif ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_UT64_
#undef RZ_ATOMIC_UT64_INIT
#if defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX) && !__WINDOWS__
#define RZ_ATOMIC_UT64_INIT(v) { .value = (v), .mtx = PTHREAD_MUTEX_INITIALIZER }
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX)
#define RZ_ATOMIC_UT64_INIT(v) { .value = (v) }
#else
#define RZ_ATOMIC_UT64_INIT(v) { .storage = (v) }
#endif
#elif ATOMIC_TYPE == RZ_ATOMIC_TYPE_ID_PTR_
#undef RZ_ATOMIC_PTR_INIT
#if defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX) && !__WINDOWS__
#define RZ_ATOMIC_PTR_INIT(v) { .value = (v), .mtx = PTHREAD_MUTEX_INITIALIZER }
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX)
#define RZ_ATOMIC_PTR_INIT(v) { .value = (v) }
#else
#define RZ_ATOMIC_PTR_INIT(v) { .storage = (v) }
#endif
#endif

RZ_API void Atomic_(init)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value);
RZ_API void Atomic_(fini)(RZ_NONNULL ATOMIC_PUBTYPE *a);
RZ_API RZ_OWN ATOMIC_PUBTYPE *Atomic_(new)(ATOMIC_CTYPE value);
RZ_API void Atomic_(free)(RZ_NULLABLE ATOMIC_PUBTYPE *a);
RZ_API ATOMIC_CTYPE Atomic_(load)(RZ_NONNULL ATOMIC_PUBTYPE *a, RzAtomicMemOrder order);
RZ_API void Atomic_(store)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order);
RZ_API ATOMIC_CTYPE Atomic_(exchange)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order);
RZ_API bool Atomic_(compare_exchange)(RZ_NONNULL ATOMIC_PUBTYPE *a, RZ_NONNULL ATOMIC_CTYPE *expected, ATOMIC_CTYPE desired, RzAtomicMemOrder order);
#if ATOMIC_HAS_ARITH
RZ_API ATOMIC_CTYPE Atomic_(fetch_add)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order);
RZ_API ATOMIC_CTYPE Atomic_(fetch_sub)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order);
RZ_API ATOMIC_CTYPE Atomic_(fetch_and)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order);
RZ_API ATOMIC_CTYPE Atomic_(fetch_or)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order);
RZ_API ATOMIC_CTYPE Atomic_(fetch_xor)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order);
#endif
