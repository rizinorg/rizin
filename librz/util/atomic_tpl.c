// SPDX-FileCopyrightText: 2026 Anton Angelov <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 *
 * Private template, included multiple times from atomic.c (with a different
 * ATOMIC_TYPE defined before each inclusion) to generate the backend-specific
 * implementation struct and function bodies for every RzAtomic* type.
 *
 */

#ifndef ATOMIC_TYPE
#error ATOMIC_TYPE should be defined before including this file
#endif

/**
 * Define the atomic value's native type.
 */
#undef ATOMIC_NATIVE_STORAGE
#if defined(ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC)
/* GCC/Clang __atomic builtins backend (GCC >= 4.9) */
#define ATOMIC_NATIVE_STORAGE ATOMIC_CTYPE
#elif defined(ATOMIC_BACKEND_EFFECTIVE_GCC_SYNC)
/* GCC __sync builtins backend (old GCC < 4.9, non-Clang) */
#if ATOMIC_TYPE == 6
#define ATOMIC_NATIVE_STORAGE void *volatile
#else
#define ATOMIC_NATIVE_STORAGE volatile ATOMIC_CTYPE
#endif
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MSVC)
/* MSVC backend */
#if ATOMIC_TYPE == 4 || ATOMIC_TYPE == 5
#define ATOMIC_NATIVE_STORAGE volatile LONGLONG
#elif ATOMIC_TYPE == 6
#define ATOMIC_NATIVE_STORAGE volatile PVOID
#else
#define ATOMIC_NATIVE_STORAGE volatile LONG
#endif
#else
/* Mutex-based fallback backend */
#define ATOMIC_NATIVE_STORAGE ATOMIC_CTYPE
#endif

#undef ATOMIC_IMPL_T
#define ATOMIC_IMPL_T Atomic_(impl_t)

#undef ATOMIC_IMPL_CAST
#define ATOMIC_IMPL_CAST(a) ((ATOMIC_IMPL_T *)(void *)&((a)->storage))

/**
 * Define macros for abstracting POSIX and Windows mutex APIs
 */
#if defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX)
#ifndef ATOMIC_MUTEX_T_DEFINED_
#define ATOMIC_MUTEX_T_DEFINED_ 1
#if __WINDOWS__
#include <rz_windows.h>
typedef CRITICAL_SECTION AtomicMutex_;
#define ATOMIC_MUTEX_INIT(m)    InitializeCriticalSection(m)
#define ATOMIC_MUTEX_LOCK(m)    EnterCriticalSection(m)
#define ATOMIC_MUTEX_UNLOCK(m)  LeaveCriticalSection(m)
#define ATOMIC_MUTEX_DESTROY(m) DeleteCriticalSection(m)
#else
#include <pthread.h>
typedef pthread_mutex_t AtomicMutex_;
#define ATOMIC_MUTEX_INIT(m)    pthread_mutex_init((m), NULL)
#define ATOMIC_MUTEX_LOCK(m)    pthread_mutex_lock(m)
#define ATOMIC_MUTEX_UNLOCK(m)  pthread_mutex_unlock(m)
#define ATOMIC_MUTEX_DESTROY(m) pthread_mutex_destroy(m)
#endif
#endif

/**
 * In a mutex-fallback backend the value and the mutex are allocated in a single heap block.
 */
#undef ATOMIC_MUTEX_BLOCK_T
#define ATOMIC_MUTEX_BLOCK_T Atomic_(mutex_block_t)
typedef struct {
	ATOMIC_CTYPE value;
	AtomicMutex_ mtx;
} ATOMIC_MUTEX_BLOCK_T;
#endif

typedef struct {
#if defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX)
	ATOMIC_MUTEX_BLOCK_T *block;
#else
	ATOMIC_NATIVE_STORAGE value;
#endif
} ATOMIC_IMPL_T;

/**
 * \brief Initializes an atomic value in place.
 *
 * Must be called once before any other rz_atomic_* operation on \p a, and
 * should be paired with a later call to the matching _fini() function. Safe
 * to use on a stack variable or a struct field.
 *
 * \param a Pointer to the atomic value to initialize.
 * \param value The initial value to store.
 */
RZ_API void Atomic_(init)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value) {
	rz_return_if_fail(a);
	RZ_STATIC_ASSERT(sizeof(ATOMIC_IMPL_T) <= sizeof(a->storage));
	ATOMIC_IMPL_T *impl = ATOMIC_IMPL_CAST(a);

#if defined(ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC)
	/* GCC/Clang __atomic builtins */
	rz_atomic_static_mem_order_check();
	__atomic_store_n(&impl->value, value, __ATOMIC_RELAXED);
#elif defined(ATOMIC_BACKEND_EFFECTIVE_GCC_SYNC)
	/* GCC __sync builtins */
	impl->value = value;
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MSVC)
	/* MSVC */
	impl->value = value;
#else
	/* Mutex-based fallback */
	impl->block = RZ_NEW0(ATOMIC_MUTEX_BLOCK_T);
	rz_return_if_fail(impl->block);
	impl->block->value = value;
	ATOMIC_MUTEX_INIT(&impl->block->mtx);
#endif
}

/**
 * \brief Finalizes an atomic value.
 *
 * No-op on native backends. Frees the heap-allocated value/mutex block on
 * the mutex-fallback backend.
 *
 * \param a Pointer to the atomic value to finalize.
 */
RZ_API void Atomic_(fini)(RZ_NONNULL ATOMIC_PUBTYPE *a) {
#if defined(ATOMIC_BACKEND_EFFECTIVE_MUTEX)
	rz_return_if_fail(a);
	ATOMIC_IMPL_T *impl = ATOMIC_IMPL_CAST(a);
	ATOMIC_MUTEX_DESTROY(&impl->block->mtx);
	free(impl->block);
	impl->block = NULL;
#endif
}

/**
 * \brief Allocates and initializes a new atomic value on the heap.
 *
 * \param value The initial value to store.
 * \return A newly allocated, initialized atomic value, or NULL on allocation failure.
 */
RZ_API RZ_OWN ATOMIC_PUBTYPE *Atomic_(new)(ATOMIC_CTYPE value) {
	ATOMIC_PUBTYPE *a = RZ_NEW(ATOMIC_PUBTYPE);
	if (!a) {
		return NULL;
	}
	Atomic_(init)(a, value);
	return a;
}

/**
 * \brief Finalizes and frees a heap-allocated atomic value created by _new().
 *
 * \param a Pointer to the atomic value to free.
 */
RZ_API void Atomic_(free)(RZ_NULLABLE ATOMIC_PUBTYPE *a) {
	if (!a) {
		return;
	}
	Atomic_(fini)(a);
	free(a);
}

/**
 * \brief Atomic compare-and-exchange (also known as compare-and-swap / CAS) operation.
 *
 * If \p a equals \p *expected, sets it to \p desired and returns true.
 * Otherwise writes the current value of \p a into \p *expected and returns
 * false.
 *
 * \param a Pointer to the atomic value to compare and exchange.
 * \param expected Pointer to the expected value; updated with the current
 * value of \p a on failure.
 * \param desired The value to set \p a to if the comparison succeeds.
 * \param order Memory ordering to use.
 */
RZ_API bool Atomic_(compare_exchange)(RZ_NONNULL ATOMIC_PUBTYPE *a, RZ_NONNULL ATOMIC_CTYPE *expected, ATOMIC_CTYPE desired, RzAtomicMemOrder order) {
	rz_return_val_if_fail(a && expected, false);
	ATOMIC_IMPL_T *impl = ATOMIC_IMPL_CAST(a);
#if defined(ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC)
	/* GCC/Clang __atomic builtins */
	RzAtomicMemOrder fail_order = derive_gcc_atomic_cas_fail_order(order);
	return __atomic_compare_exchange_n(&impl->value, expected, desired, false, order, fail_order);
#elif defined(ATOMIC_BACKEND_EFFECTIVE_GCC_SYNC)
	/* GCC __sync builtins */
	(void)order;
	ATOMIC_CTYPE old = (ATOMIC_CTYPE)__sync_val_compare_and_swap(&impl->value, *expected, desired);
	if (old == *expected) {
		return true;
	}
	*expected = old;
	return false;
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MSVC)
	/* MSVC */
	ATOMIC_CTYPE old;
#if ATOMIC_TYPE == 4 || ATOMIC_TYPE == 5
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		old = (ATOMIC_CTYPE)InterlockedCompareExchangeAcquire64(&impl->value, (LONGLONG)desired, (LONGLONG)*expected);
		break;
	case RZ_ATOMIC_RELEASE:
		old = (ATOMIC_CTYPE)InterlockedCompareExchangeRelease64(&impl->value, (LONGLONG)desired, (LONGLONG)*expected);
		break;
	case RZ_ATOMIC_RELAXED:
		old = (ATOMIC_CTYPE)InterlockedCompareExchangeNoFence64(&impl->value, (LONGLONG)desired, (LONGLONG)*expected);
		break;
	default:
		old = (ATOMIC_CTYPE)_InterlockedCompareExchange64(&impl->value, (LONGLONG)desired, (LONGLONG)*expected);
		break;
	}
#elif ATOMIC_TYPE == 6
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		old = (ATOMIC_CTYPE)InterlockedCompareExchangePointerAcquire(&impl->value, (PVOID)desired, (PVOID)*expected);
		break;
	case RZ_ATOMIC_RELEASE:
		old = (ATOMIC_CTYPE)InterlockedCompareExchangePointerRelease(&impl->value, (PVOID)desired, (PVOID)*expected);
		break;
	case RZ_ATOMIC_RELAXED:
		old = (ATOMIC_CTYPE)InterlockedCompareExchangePointerNoFence(&impl->value, (PVOID)desired, (PVOID)*expected);
		break;
	default:
		old = (ATOMIC_CTYPE)_InterlockedCompareExchangePointer(&impl->value, (PVOID)desired, (PVOID)*expected);
		break;
	}
#else
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		old = (ATOMIC_CTYPE)InterlockedCompareExchangeAcquire(&impl->value, (LONG)desired, (LONG)*expected);
		break;
	case RZ_ATOMIC_RELEASE:
		old = (ATOMIC_CTYPE)InterlockedCompareExchangeRelease(&impl->value, (LONG)desired, (LONG)*expected);
		break;
	case RZ_ATOMIC_RELAXED:
		old = (ATOMIC_CTYPE)InterlockedCompareExchangeNoFence(&impl->value, (LONG)desired, (LONG)*expected);
		break;
	default:
		old = (ATOMIC_CTYPE)_InterlockedCompareExchange(&impl->value, (LONG)desired, (LONG)*expected);
		break;
	}
#endif
	if (old == *expected) {
		return true;
	}
	*expected = old;
	return false;
#else
	/* Mutex-based fallback */
	(void)order;
	ATOMIC_MUTEX_LOCK(&impl->block->mtx);
	bool ok = (impl->block->value == *expected);
	if (ok) {
		impl->block->value = desired;
	} else {
		*expected = impl->block->value;
	}
	ATOMIC_MUTEX_UNLOCK(&impl->block->mtx);
	return ok;
#endif
}

/**
 * \brief Atomically replaces the value of \p a with \p value.
 *
 * \param a Pointer to the atomic value to modify.
 * \param value The new value to store.
 * \param order Memory ordering to use.
 * \return The previous value of \p a.
 */
RZ_API ATOMIC_CTYPE Atomic_(exchange)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order) {
	rz_return_val_if_fail(a, (ATOMIC_CTYPE)0);
	ATOMIC_IMPL_T *impl = ATOMIC_IMPL_CAST(a);
#if defined(ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC)
	/* GCC/Clang __atomic builtins */
	return __atomic_exchange_n(&impl->value, value, order);
#elif defined(ATOMIC_BACKEND_EFFECTIVE_GCC_SYNC)
	/* GCC __sync builtins */
	(void)order;
	ATOMIC_CTYPE guess = (ATOMIC_CTYPE)0;
	ATOMIC_CTYPE old = (ATOMIC_CTYPE)__sync_val_compare_and_swap(&impl->value, guess, value);
	while (old != guess) {
		guess = old;
		old = (ATOMIC_CTYPE)__sync_val_compare_and_swap(&impl->value, guess, value);
	}
	return old;
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MSVC)
	/* MSVC */
#if ATOMIC_TYPE == 4 || ATOMIC_TYPE == 5
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		return (ATOMIC_CTYPE)InterlockedExchangeAcquire64(&impl->value, (LONGLONG)value);
	case RZ_ATOMIC_RELAXED:
		return (ATOMIC_CTYPE)InterlockedExchangeNoFence64(&impl->value, (LONGLONG)value);
	default:
		return (ATOMIC_CTYPE)_InterlockedExchange64(&impl->value, (LONGLONG)value);
	}
#elif ATOMIC_TYPE == 6
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		return (ATOMIC_CTYPE)InterlockedExchangePointerAcquire(&impl->value, (PVOID)value);
	case RZ_ATOMIC_RELAXED:
		return (ATOMIC_CTYPE)InterlockedExchangePointerNoFence(&impl->value, (PVOID)value);
	default:
		return (ATOMIC_CTYPE)_InterlockedExchangePointer(&impl->value, (PVOID)value);
	}
#else
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		return (ATOMIC_CTYPE)InterlockedExchangeAcquire(&impl->value, (LONG)value);
	case RZ_ATOMIC_RELAXED:
		return (ATOMIC_CTYPE)InterlockedExchangeNoFence(&impl->value, (LONG)value);
	default:
		return (ATOMIC_CTYPE)_InterlockedExchange(&impl->value, (LONG)value);
	}
#endif
#else
	/* Mutex-based fallback */
	(void)order;
	ATOMIC_MUTEX_LOCK(&impl->block->mtx);
	ATOMIC_CTYPE old = impl->block->value;
	impl->block->value = value;
	ATOMIC_MUTEX_UNLOCK(&impl->block->mtx);
	return old;
#endif
}

/**
 * \brief Atomically reads and returns the current value of \p a.
 *
 * \param a Pointer to the atomic value to read.
 * \param order Memory ordering to use. `RZ_ATOMIC_RELEASE`/`RZ_ATOMIC_ACQ_REL`
 * 				are invalid for a load. Passing either one is undefined behavior.
 * \return The current value of \p a.
 */
RZ_API ATOMIC_CTYPE Atomic_(load)(RZ_NONNULL ATOMIC_PUBTYPE *a, RzAtomicMemOrder order) {
	rz_return_val_if_fail(a, (ATOMIC_CTYPE)0);

#if defined(ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC)
	/* GCC/Clang __atomic builtins */
	ATOMIC_IMPL_T *impl = ATOMIC_IMPL_CAST(a);
	return __atomic_load_n(&impl->value, order);
#else
	ATOMIC_CTYPE expected = (ATOMIC_CTYPE)0;
	Atomic_(compare_exchange)(a, &expected, expected, order);
	return expected;
#endif
}

/**
 * \brief Atomically replaces the value of \p a with \p value.
 *
 * \param a Pointer to the atomic value to modify.
 * \param value The new value to store.
 * \param order Memory ordering to use. RZ_ATOMIC_ACQUIRE/RZ_ATOMIC_ACQ_REL
 * are invalid for a store (same restriction as C11's atomic_store_explicit).
 * passing either is undefined behavior.
 */
RZ_API void Atomic_(store)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order) {
	rz_return_if_fail(a);

#if defined(ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC)
	ATOMIC_IMPL_T *impl = ATOMIC_IMPL_CAST(a);
	__atomic_store_n(&impl->value, value, order);
#else
	(void)Atomic_(exchange)(a, value, order);
#endif
}

#if ATOMIC_HAS_ARITH

/**
 * \brief Atomically adds \p value to \p a.
 *
 * \param a Pointer to the atomic value to modify.
 * \param value The value to add.
 * \param order Memory ordering to use.
 * \return The value of \p a prior to this call.
 */
RZ_API ATOMIC_CTYPE Atomic_(fetch_add)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order) {
	rz_return_val_if_fail(a, (ATOMIC_CTYPE)0);
	ATOMIC_IMPL_T *impl = ATOMIC_IMPL_CAST(a);
#if defined(ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC)
	/* GCC/Clang __atomic builtins */
	return __atomic_fetch_add(&impl->value, value, order);
#elif defined(ATOMIC_BACKEND_EFFECTIVE_GCC_SYNC)
	/* GCC __sync builtins */
	(void)order;
	return (ATOMIC_CTYPE)__sync_fetch_and_add(&impl->value, value);
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MSVC)
	/* MSVC */
#if ATOMIC_TYPE == 4 || ATOMIC_TYPE == 5
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		return (ATOMIC_CTYPE)InterlockedExchangeAddAcquire64(&impl->value, (LONGLONG)value);
	case RZ_ATOMIC_RELEASE:
		return (ATOMIC_CTYPE)InterlockedExchangeAddRelease64(&impl->value, (LONGLONG)value);
	case RZ_ATOMIC_RELAXED:
		return (ATOMIC_CTYPE)InterlockedExchangeAddNoFence64(&impl->value, (LONGLONG)value);
	default:
		return (ATOMIC_CTYPE)_InterlockedExchangeAdd64(&impl->value, (LONGLONG)value);
	}
#else
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		return (ATOMIC_CTYPE)InterlockedExchangeAddAcquire(&impl->value, (LONG)value);
	case RZ_ATOMIC_RELEASE:
		return (ATOMIC_CTYPE)InterlockedExchangeAddRelease(&impl->value, (LONG)value);
	case RZ_ATOMIC_RELAXED:
		return (ATOMIC_CTYPE)InterlockedExchangeAddNoFence(&impl->value, (LONG)value);
	default:
		return (ATOMIC_CTYPE)_InterlockedExchangeAdd(&impl->value, (LONG)value);
	}
#endif
#else
	/* Mutex-based fallback */
	(void)order;
	ATOMIC_MUTEX_LOCK(&impl->block->mtx);
	ATOMIC_CTYPE old = impl->block->value;
	/* Cast to unsigned to avoid signed integer overflow for st32/st64 */
#if ATOMIC_TYPE == 2 || ATOMIC_TYPE == 3
	impl->block->value = (ATOMIC_CTYPE)((ut32)impl->block->value + (ut32)value);
#else
	impl->block->value = (ATOMIC_CTYPE)((ut64)impl->block->value + (ut64)value);
#endif
	ATOMIC_MUTEX_UNLOCK(&impl->block->mtx);
	return old;
#endif
}

/**
 * \brief Atomically subtracts \p value from \p a.
 *
 * \param a Pointer to the atomic value to modify.
 * \param value The value to subtract.
 * \param order Memory ordering to use.
 * \return The value of \p a prior to this call.
 */
RZ_API ATOMIC_CTYPE Atomic_(fetch_sub)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order) {
	rz_return_val_if_fail(a, (ATOMIC_CTYPE)0);
	ATOMIC_IMPL_T *impl = ATOMIC_IMPL_CAST(a);
#if defined(ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC)
	/* GCC/Clang __atomic builtins */
	return __atomic_fetch_sub(&impl->value, value, order);
#elif defined(ATOMIC_BACKEND_EFFECTIVE_GCC_SYNC)
	/* GCC __sync builtins */
	(void)order;
	return (ATOMIC_CTYPE)__sync_fetch_and_sub(&impl->value, value);
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MSVC)
	/* MSVC */
#if ATOMIC_TYPE == 4 || ATOMIC_TYPE == 5
	LONGLONG neg = (LONGLONG)((ut64)0 - (ut64)value);
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		return (ATOMIC_CTYPE)InterlockedExchangeAddAcquire64(&impl->value, neg);
	case RZ_ATOMIC_RELEASE:
		return (ATOMIC_CTYPE)InterlockedExchangeAddRelease64(&impl->value, neg);
	case RZ_ATOMIC_RELAXED:
		return (ATOMIC_CTYPE)InterlockedExchangeAddNoFence64(&impl->value, neg);
	default:
		return (ATOMIC_CTYPE)_InterlockedExchangeAdd64(&impl->value, neg);
	}
#else
	LONG neg = (LONG)((ut32)0 - (ut32)value);
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		return (ATOMIC_CTYPE)InterlockedExchangeAddAcquire(&impl->value, neg);
	case RZ_ATOMIC_RELEASE:
		return (ATOMIC_CTYPE)InterlockedExchangeAddRelease(&impl->value, neg);
	case RZ_ATOMIC_RELAXED:
		return (ATOMIC_CTYPE)InterlockedExchangeAddNoFence(&impl->value, neg);
	default:
		return (ATOMIC_CTYPE)_InterlockedExchangeAdd(&impl->value, neg);
	}
#endif
#else
	/* Mutex-based fallback */
	(void)order;
	ATOMIC_MUTEX_LOCK(&impl->block->mtx);
	ATOMIC_CTYPE old = impl->block->value;
	/* Cast to unsigned to avoid signed integer overflow for st32/st64 */
#if ATOMIC_TYPE == 2 || ATOMIC_TYPE == 3
	impl->block->value = (ATOMIC_CTYPE)((ut32)impl->block->value - (ut32)value);
#else
	impl->block->value = (ATOMIC_CTYPE)((ut64)impl->block->value - (ut64)value);
#endif
	ATOMIC_MUTEX_UNLOCK(&impl->block->mtx);
	return old;
#endif
}

/**
 * \brief Atomically applies a bitwise AND of \p value onto \p a.
 *
 * \param a Pointer to the atomic value to modify.
 * \param value The value to AND with.
 * \param order Memory ordering to use.
 * \return The value of \p a prior to this call.
 */
RZ_API ATOMIC_CTYPE Atomic_(fetch_and)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order) {
	rz_return_val_if_fail(a, (ATOMIC_CTYPE)0);
	ATOMIC_IMPL_T *impl = ATOMIC_IMPL_CAST(a);
#if defined(ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC)
	/* GCC/Clang __atomic builtins */
	return __atomic_fetch_and(&impl->value, value, order);
#elif defined(ATOMIC_BACKEND_EFFECTIVE_GCC_SYNC)
	/* GCC __sync builtins */
	(void)order;
	return (ATOMIC_CTYPE)__sync_fetch_and_and(&impl->value, value);
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MSVC)
	/* MSVC */
#if ATOMIC_TYPE == 4 || ATOMIC_TYPE == 5
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		return (ATOMIC_CTYPE)InterlockedAnd64Acquire(&impl->value, (LONGLONG)value);
	case RZ_ATOMIC_RELEASE:
		return (ATOMIC_CTYPE)InterlockedAnd64Release(&impl->value, (LONGLONG)value);
	case RZ_ATOMIC_RELAXED:
		return (ATOMIC_CTYPE)InterlockedAnd64NoFence(&impl->value, (LONGLONG)value);
	default:
		return (ATOMIC_CTYPE)_InterlockedAnd64(&impl->value, (LONGLONG)value);
	}
#else
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		return (ATOMIC_CTYPE)InterlockedAndAcquire(&impl->value, (LONG)value);
	case RZ_ATOMIC_RELEASE:
		return (ATOMIC_CTYPE)InterlockedAndRelease(&impl->value, (LONG)value);
	case RZ_ATOMIC_RELAXED:
		return (ATOMIC_CTYPE)InterlockedAndNoFence(&impl->value, (LONG)value);
	default:
		return (ATOMIC_CTYPE)_InterlockedAnd(&impl->value, (LONG)value);
	}
#endif
#else
	/* Mutex-based fallback */
	(void)order;
	ATOMIC_MUTEX_LOCK(&impl->block->mtx);
	ATOMIC_CTYPE old = impl->block->value;
	impl->block->value &= value;
	ATOMIC_MUTEX_UNLOCK(&impl->block->mtx);
	return old;
#endif
}

/**
 * \brief Atomically applies a bitwise OR of \p value onto \p a.
 *
 * \param a Pointer to the atomic value to modify.
 * \param value The value to OR with.
 * \param order Memory ordering to use.
 * \return The value of \p a prior to this call.
 */
RZ_API ATOMIC_CTYPE Atomic_(fetch_or)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order) {
	rz_return_val_if_fail(a, (ATOMIC_CTYPE)0);
	ATOMIC_IMPL_T *impl = ATOMIC_IMPL_CAST(a);
#if defined(ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC)
	/* GCC/Clang __atomic builtins */
	return __atomic_fetch_or(&impl->value, value, order);
#elif defined(ATOMIC_BACKEND_EFFECTIVE_GCC_SYNC)
	/* GCC __sync builtins */
	(void)order;
	return (ATOMIC_CTYPE)__sync_fetch_and_or(&impl->value, value);
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MSVC)
	/* MSVC */
#if ATOMIC_TYPE == 4 || ATOMIC_TYPE == 5
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		return (ATOMIC_CTYPE)InterlockedOr64Acquire(&impl->value, (LONGLONG)value);
	case RZ_ATOMIC_RELEASE:
		return (ATOMIC_CTYPE)InterlockedOr64Release(&impl->value, (LONGLONG)value);
	case RZ_ATOMIC_RELAXED:
		return (ATOMIC_CTYPE)InterlockedOr64NoFence(&impl->value, (LONGLONG)value);
	default:
		return (ATOMIC_CTYPE)_InterlockedOr64(&impl->value, (LONGLONG)value);
	}
#else
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		return (ATOMIC_CTYPE)InterlockedOrAcquire(&impl->value, (LONG)value);
	case RZ_ATOMIC_RELEASE:
		return (ATOMIC_CTYPE)InterlockedOrRelease(&impl->value, (LONG)value);
	case RZ_ATOMIC_RELAXED:
		return (ATOMIC_CTYPE)InterlockedOrNoFence(&impl->value, (LONG)value);
	default:
		return (ATOMIC_CTYPE)_InterlockedOr(&impl->value, (LONG)value);
	}
#endif
#else
	/* Mutex-based fallback */
	(void)order;
	ATOMIC_MUTEX_LOCK(&impl->block->mtx);
	ATOMIC_CTYPE old = impl->block->value;
	impl->block->value |= value;
	ATOMIC_MUTEX_UNLOCK(&impl->block->mtx);
	return old;
#endif
}

/**
 * \brief Atomically applies a bitwise XOR of \p value onto \p a.
 *
 * \param a Pointer to the atomic value to modify.
 * \param value The value to XOR with.
 * \param order Memory ordering to use.
 * \return The value of \p a prior to this call.
 */
RZ_API ATOMIC_CTYPE Atomic_(fetch_xor)(RZ_NONNULL ATOMIC_PUBTYPE *a, ATOMIC_CTYPE value, RzAtomicMemOrder order) {
	rz_return_val_if_fail(a, (ATOMIC_CTYPE)0);
	ATOMIC_IMPL_T *impl = ATOMIC_IMPL_CAST(a);
#if defined(ATOMIC_BACKEND_EFFECTIVE_GCC_ATOMIC)
	/* GCC/Clang __atomic builtins */
	return __atomic_fetch_xor(&impl->value, value, order);
#elif defined(ATOMIC_BACKEND_EFFECTIVE_GCC_SYNC)
	/* GCC __sync builtins */
	(void)order;
	return (ATOMIC_CTYPE)__sync_fetch_and_xor(&impl->value, value);
#elif defined(ATOMIC_BACKEND_EFFECTIVE_MSVC)
	/* MSVC */
#if ATOMIC_TYPE == 4 || ATOMIC_TYPE == 5
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		return (ATOMIC_CTYPE)InterlockedXor64Acquire(&impl->value, (LONGLONG)value);
	case RZ_ATOMIC_RELEASE:
		return (ATOMIC_CTYPE)InterlockedXor64Release(&impl->value, (LONGLONG)value);
	case RZ_ATOMIC_RELAXED:
		return (ATOMIC_CTYPE)InterlockedXor64NoFence(&impl->value, (LONGLONG)value);
	default:
		return (ATOMIC_CTYPE)_InterlockedXor64(&impl->value, (LONGLONG)value);
	}
#else
	switch (order) {
	case RZ_ATOMIC_ACQUIRE:
		return (ATOMIC_CTYPE)InterlockedXorAcquire(&impl->value, (LONG)value);
	case RZ_ATOMIC_RELEASE:
		return (ATOMIC_CTYPE)InterlockedXorRelease(&impl->value, (LONG)value);
	case RZ_ATOMIC_RELAXED:
		return (ATOMIC_CTYPE)InterlockedXorNoFence(&impl->value, (LONG)value);
	default:
		return (ATOMIC_CTYPE)_InterlockedXor(&impl->value, (LONG)value);
	}
#endif
#else
	/* Mutex-based fallback */
	(void)order;
	ATOMIC_MUTEX_LOCK(&impl->block->mtx);
	ATOMIC_CTYPE old = impl->block->value;
	impl->block->value ^= value;
	ATOMIC_MUTEX_UNLOCK(&impl->block->mtx);
	return old;
#endif
}

#endif /* ATOMIC_HAS_ARITH */
