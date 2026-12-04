// SPDX-FileCopyrightText: 2026 Anton Angelov <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util/rz_atomic.h>
#include <rz_th.h>
#include "minunit.h"

static const RzAtomicMemOrder all_orders[] = {
	RZ_ATOMIC_RELAXED,
	RZ_ATOMIC_ACQUIRE,
	RZ_ATOMIC_RELEASE,
	RZ_ATOMIC_ACQ_REL,
	RZ_ATOMIC_SEQ_CST,
};

bool test_atomic_bool(void) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(all_orders); i++) {
		RzAtomicMemOrder order = all_orders[i];
		RzAtomicBool a;
		rz_atomic_bool_init(&a, false);
		mu_assert_eq(rz_atomic_bool_load(&a, order), false, "initial value");

		rz_atomic_bool_store(&a, true, order);
		mu_assert_eq(rz_atomic_bool_load(&a, order), true, "store");

		bool old = rz_atomic_bool_exchange(&a, false, order);
		mu_assert_eq(old, true, "exchange returns old value");
		mu_assert_eq(rz_atomic_bool_load(&a, order), false, "exchange applied new value");

		bool expected = true;
		bool ok = rz_atomic_bool_compare_exchange(&a, &expected, true, order);
		mu_assert_eq(ok, false, "cas fails on mismatch");
		mu_assert_eq(expected, false, "cas writes current value into expected on failure");

		expected = false;
		ok = rz_atomic_bool_compare_exchange(&a, &expected, true, order);
		mu_assert_eq(ok, true, "cas succeeds on match");
		mu_assert_eq(rz_atomic_bool_load(&a, order), true, "cas applied desired value");

		rz_atomic_bool_fini(&a);
	}
	mu_end;
}

bool test_atomic_ptr(void) {
	int x = 1, y = 2;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(all_orders); i++) {
		RzAtomicMemOrder order = all_orders[i];
		RzAtomicPtr a;
		rz_atomic_ptr_init(&a, &x);
		mu_assert_eq(rz_atomic_ptr_load(&a, order) == &x, true, "initial value");

		void *old = rz_atomic_ptr_exchange(&a, &y, order);
		mu_assert_eq(old == &x, true, "exchange returns old value");
		mu_assert_eq(rz_atomic_ptr_load(&a, order) == &y, true, "exchange applied new value");

		void *expected = &x;
		bool ok = rz_atomic_ptr_compare_exchange(&a, &expected, &x, order);
		mu_assert_eq(ok, false, "cas fails on mismatch");
		mu_assert_eq(expected == &y, true, "cas writes current value into expected on failure");

		expected = &y;
		ok = rz_atomic_ptr_compare_exchange(&a, &expected, &x, order);
		mu_assert_eq(ok, true, "cas succeeds on match");
		mu_assert_eq(rz_atomic_ptr_load(&a, order) == &x, true, "cas applied desired value");

		rz_atomic_ptr_fini(&a);
	}
	mu_end;
}

bool test_atomic_st32(void) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(all_orders); i++) {
		RzAtomicMemOrder order = all_orders[i];
		RzAtomicSt32 a;
		rz_atomic_st32_init(&a, 10);
		mu_assert_eq(rz_atomic_st32_load(&a, order), 10, "initial value");

		rz_atomic_st32_store(&a, 20, order);
		mu_assert_eq(rz_atomic_st32_load(&a, order), 20, "store");

		st32 old = rz_atomic_st32_exchange(&a, 30, order);
		mu_assert_eq(old, 20, "exchange returns old value");

		st32 expected = 99;
		bool ok = rz_atomic_st32_compare_exchange(&a, &expected, 40, order);
		mu_assert_eq(ok, false, "cas fails on mismatch");
		mu_assert_eq(expected, 30, "cas writes current value into expected on failure");

		expected = 30;
		ok = rz_atomic_st32_compare_exchange(&a, &expected, 40, order);
		mu_assert_eq(ok, true, "cas succeeds on match");
		mu_assert_eq(rz_atomic_st32_load(&a, order), 40, "cas applied desired value");

		old = rz_atomic_st32_fetch_add(&a, 5, order);
		mu_assert_eq(old, 40, "fetch_add returns old value");
		mu_assert_eq(rz_atomic_st32_load(&a, order), 45, "fetch_add applied");

		old = rz_atomic_st32_fetch_sub(&a, 15, order);
		mu_assert_eq(old, 45, "fetch_sub returns old value");
		mu_assert_eq(rz_atomic_st32_load(&a, order), 30, "fetch_sub applied");

		rz_atomic_st32_store(&a, 0xF0, order);
		old = rz_atomic_st32_fetch_and(&a, 0x0F, order);
		mu_assert_eq(old, 0xF0, "fetch_and returns old value");
		mu_assert_eq(rz_atomic_st32_load(&a, order), 0x00, "fetch_and applied");

		old = rz_atomic_st32_fetch_or(&a, 0x0F, order);
		mu_assert_eq(old, 0x00, "fetch_or returns old value");
		mu_assert_eq(rz_atomic_st32_load(&a, order), 0x0F, "fetch_or applied");

		old = rz_atomic_st32_fetch_xor(&a, 0x0F, order);
		mu_assert_eq(old, 0x0F, "fetch_xor returns old value");
		mu_assert_eq(rz_atomic_st32_load(&a, order), 0x00, "fetch_xor applied");

		old = rz_atomic_st32_fetch_add(&a, 1, order);
		mu_assert_eq(old + 1, 1, "fetch_add(1) as inc");
		old = rz_atomic_st32_fetch_sub(&a, 1, order);
		mu_assert_eq(old - 1, 0, "fetch_sub(1) as dec");

		rz_atomic_st32_store(&a, ST32_MAX, order);
		old = rz_atomic_st32_fetch_add(&a, 1, order);
		mu_assert_eq(old, ST32_MAX, "fetch_add returns old value at max");
		mu_assert_eq(rz_atomic_st32_load(&a, order), ST32_MIN, "fetch_add wraps max -> min");

		rz_atomic_st32_store(&a, ST32_MIN, order);
		old = rz_atomic_st32_fetch_sub(&a, 1, order);
		mu_assert_eq(old, ST32_MIN, "fetch_sub returns old value at min");
		mu_assert_eq(rz_atomic_st32_load(&a, order), ST32_MAX, "fetch_sub wraps min -> max");

		rz_atomic_st32_store(&a, 0, order);
		old = rz_atomic_st32_fetch_sub(&a, ST32_MIN, order);
		mu_assert_eq(old, 0, "fetch_sub(ST32_MIN) returns old value");
		mu_assert_eq(rz_atomic_st32_load(&a, order), ST32_MIN, "fetch_sub(ST32_MIN) wraps correctly, not UB");

		rz_atomic_st32_fini(&a);
	}
	mu_end;
}

bool test_atomic_ut32(void) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(all_orders); i++) {
		RzAtomicMemOrder order = all_orders[i];
		RzAtomicUt32 a;
		rz_atomic_ut32_init(&a, 10);
		mu_assert_eq(rz_atomic_ut32_load(&a, order), 10, "initial value");
		rz_atomic_ut32_store(&a, 20, order);
		mu_assert_eq(rz_atomic_ut32_load(&a, order), 20, "store");
		ut32 old = rz_atomic_ut32_exchange(&a, 30, order);
		mu_assert_eq(old, 20, "exchange returns old value");
		ut32 expected = 30;
		bool ok = rz_atomic_ut32_compare_exchange(&a, &expected, 40, order);
		mu_assert_eq(ok, true, "cas succeeds on match");
		mu_assert_eq(rz_atomic_ut32_load(&a, order), 40, "cas applied desired value");
		old = rz_atomic_ut32_fetch_add(&a, 5, order);
		mu_assert_eq(old, 40, "fetch_add returns old value");
		mu_assert_eq(rz_atomic_ut32_load(&a, order), 45, "fetch_add applied");
		old = rz_atomic_ut32_fetch_add(&a, 1, order);
		mu_assert_eq(old + 1, 46, "fetch_add(1) as inc");

		rz_atomic_ut32_store(&a, UT32_MAX, order);
		old = rz_atomic_ut32_fetch_add(&a, 1, order);
		mu_assert_eq(old, UT32_MAX, "fetch_add returns old value at max");
		mu_assert_eq(rz_atomic_ut32_load(&a, order), 0, "fetch_add wraps max -> 0");

		rz_atomic_ut32_store(&a, 0, order);
		old = rz_atomic_ut32_fetch_sub(&a, 1, order);
		mu_assert_eq(old, 0, "fetch_sub returns old value at 0");
		mu_assert_eq(rz_atomic_ut32_load(&a, order), UT32_MAX, "fetch_sub wraps 0 -> max");

		rz_atomic_ut32_store(&a, 0, order);
		old = rz_atomic_ut32_fetch_sub(&a, 0x80000000U, order);
		mu_assert_eq(old, 0, "fetch_sub(0x80000000) returns old value");
		mu_assert_eq(rz_atomic_ut32_load(&a, order), 0x80000000U, "fetch_sub(0x80000000) wraps correctly, not UB");

		rz_atomic_ut32_fini(&a);
	}
	mu_end;
}

bool test_atomic_st64(void) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(all_orders); i++) {
		RzAtomicMemOrder order = all_orders[i];
		RzAtomicSt64 a;
		rz_atomic_st64_init(&a, 1000000000000LL);
		mu_assert_eq(rz_atomic_st64_load(&a, order), 1000000000000LL, "initial value");
		st64 old = rz_atomic_st64_fetch_add(&a, 1, order);
		mu_assert_eq(old, 1000000000000LL, "fetch_add returns old value");
		mu_assert_eq(rz_atomic_st64_load(&a, order), 1000000000001LL, "fetch_add applied");
		st64 expected = 1000000000001LL;
		bool ok = rz_atomic_st64_compare_exchange(&a, &expected, 42, order);
		mu_assert_eq(ok, true, "cas succeeds on match");
		mu_assert_eq(rz_atomic_st64_load(&a, order), 42, "cas applied desired value");

		rz_atomic_st64_store(&a, ST64_MAX, order);
		old = rz_atomic_st64_fetch_add(&a, 1, order);
		mu_assert_eq(old, ST64_MAX, "fetch_add returns old value at max");
		mu_assert_eq(rz_atomic_st64_load(&a, order), ST64_MIN, "fetch_add wraps max -> min");

		rz_atomic_st64_store(&a, ST64_MIN, order);
		old = rz_atomic_st64_fetch_sub(&a, 1, order);
		mu_assert_eq(old, ST64_MIN, "fetch_sub returns old value at min");
		mu_assert_eq(rz_atomic_st64_load(&a, order), ST64_MAX, "fetch_sub wraps min -> max");

		rz_atomic_st64_store(&a, 0, order);
		old = rz_atomic_st64_fetch_sub(&a, ST64_MIN, order);
		mu_assert_eq(old, 0, "fetch_sub(ST64_MIN) returns old value");
		mu_assert_eq(rz_atomic_st64_load(&a, order), ST64_MIN, "fetch_sub(ST64_MIN) wraps correctly, not UB");

		rz_atomic_st64_fini(&a);
	}
	mu_end;
}

bool test_atomic_ut64(void) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(all_orders); i++) {
		RzAtomicMemOrder order = all_orders[i];
		RzAtomicUt64 a;
		rz_atomic_ut64_init(&a, 0xFFFFFFFF00000000ULL);
		mu_assert_eq(rz_atomic_ut64_load(&a, order), 0xFFFFFFFF00000000ULL, "initial value");
		ut64 old = rz_atomic_ut64_fetch_or(&a, 0xFF, order);
		mu_assert_eq(old, 0xFFFFFFFF00000000ULL, "fetch_or returns old value");
		mu_assert_eq(rz_atomic_ut64_load(&a, order), 0xFFFFFFFF000000FFULL, "fetch_or applied");

		rz_atomic_ut64_store(&a, UT64_MAX, order);
		old = rz_atomic_ut64_fetch_add(&a, 1, order);
		mu_assert_eq(old, UT64_MAX, "fetch_add returns old value at max");
		mu_assert_eq(rz_atomic_ut64_load(&a, order), 0, "fetch_add wraps max -> 0");

		rz_atomic_ut64_store(&a, 0, order);
		old = rz_atomic_ut64_fetch_sub(&a, 1, order);
		mu_assert_eq(old, 0, "fetch_sub returns old value at 0");
		mu_assert_eq(rz_atomic_ut64_load(&a, order), UT64_MAX, "fetch_sub wraps 0 -> max");

		rz_atomic_ut64_store(&a, 0, order);
		old = rz_atomic_ut64_fetch_sub(&a, 0x8000000000000000ULL, order);
		mu_assert_eq(old, 0, "fetch_sub(0x8000000000000000) returns old value");
		mu_assert_eq(rz_atomic_ut64_load(&a, order), 0x8000000000000000ULL, "fetch_sub(0x8000000000000000) wraps correctly, not UB");

		rz_atomic_ut64_fini(&a);
	}
	mu_end;
}

bool test_atomic_static_init(void) {
	static RzAtomicBool sa = RZ_ATOMIC_BOOL_INIT(true);
	mu_assert_eq(rz_atomic_bool_load(&sa, RZ_ATOMIC_SEQ_CST), true, "static bool initial value");
	rz_atomic_bool_store(&sa, false, RZ_ATOMIC_SEQ_CST);
	mu_assert_eq(rz_atomic_bool_load(&sa, RZ_ATOMIC_SEQ_CST), false, "static bool store after static init");
	rz_atomic_bool_fini(&sa);

	static RzAtomicSt32 ss32 = RZ_ATOMIC_ST32_INIT(-42);
	mu_assert_eq(rz_atomic_st32_load(&ss32, RZ_ATOMIC_SEQ_CST), -42, "static st32 initial value");
	rz_atomic_st32_store(&ss32, 42, RZ_ATOMIC_SEQ_CST);
	mu_assert_eq(rz_atomic_st32_load(&ss32, RZ_ATOMIC_SEQ_CST), 42, "static st32 store after static init");
	rz_atomic_st32_fini(&ss32);

	static RzAtomicUt32 su32 = RZ_ATOMIC_UT32_INIT(42U);
	mu_assert_eq(rz_atomic_ut32_load(&su32, RZ_ATOMIC_SEQ_CST), 42U, "static ut32 initial value");
	rz_atomic_ut32_store(&su32, 7U, RZ_ATOMIC_SEQ_CST);
	mu_assert_eq(rz_atomic_ut32_load(&su32, RZ_ATOMIC_SEQ_CST), 7U, "static ut32 store after static init");
	rz_atomic_ut32_fini(&su32);

	static RzAtomicSt64 ss64 = RZ_ATOMIC_ST64_INIT(-1000000000000LL);
	mu_assert_eq(rz_atomic_st64_load(&ss64, RZ_ATOMIC_SEQ_CST), -1000000000000LL, "static st64 initial value");
	rz_atomic_st64_store(&ss64, 1000000000000LL, RZ_ATOMIC_SEQ_CST);
	mu_assert_eq(rz_atomic_st64_load(&ss64, RZ_ATOMIC_SEQ_CST), 1000000000000LL, "static st64 store after static init");
	rz_atomic_st64_fini(&ss64);

	static RzAtomicUt64 su64 = RZ_ATOMIC_UT64_INIT(0xFFFFFFFF00000000ULL);
	mu_assert_eq(rz_atomic_ut64_load(&su64, RZ_ATOMIC_SEQ_CST), 0xFFFFFFFF00000000ULL, "static ut64 initial value");
	rz_atomic_ut64_store(&su64, 1ULL, RZ_ATOMIC_SEQ_CST);
	mu_assert_eq(rz_atomic_ut64_load(&su64, RZ_ATOMIC_SEQ_CST), 1ULL, "static ut64 store after static init");
	rz_atomic_ut64_fini(&su64);

	static int x = 1, y = 2;
	static RzAtomicPtr sp = RZ_ATOMIC_PTR_INIT(&x);
	mu_assert_eq(rz_atomic_ptr_load(&sp, RZ_ATOMIC_SEQ_CST) == &x, true, "static ptr initial value");
	rz_atomic_ptr_store(&sp, &y, RZ_ATOMIC_SEQ_CST);
	mu_assert_eq(rz_atomic_ptr_load(&sp, RZ_ATOMIC_SEQ_CST) == &y, true, "static ptr store after static init");
	rz_atomic_ptr_fini(&sp);

	mu_end;
}

#define N_THREADS        8
#define ITERS_PER_THREAD 10000

static RzAtomicSt32 g_counter;

static void *atomic_test_worker(void *user) {
	(void)user;
	for (int i = 0; i < ITERS_PER_THREAD; i++) {
		rz_atomic_st32_fetch_add(&g_counter, 1, RZ_ATOMIC_SEQ_CST);
	}
	return NULL;
}

bool test_atomic_concurrency(void) {
	rz_atomic_st32_init(&g_counter, 0);

	RzThread *threads[N_THREADS];
	for (int i = 0; i < N_THREADS; i++) {
		threads[i] = rz_th_new(atomic_test_worker, NULL);
		mu_assert_notnull(threads[i], "rz_th_new");
	}
	for (int i = 0; i < N_THREADS; i++) {
		rz_th_wait(threads[i]);
		rz_th_free(threads[i]);
	}

	mu_assert_eq(rz_atomic_st32_load(&g_counter, RZ_ATOMIC_SEQ_CST), N_THREADS * ITERS_PER_THREAD, "exact count under contention");
	rz_atomic_st32_fini(&g_counter);
	mu_end;
}

int all_tests() {
	mu_run_test(test_atomic_bool);
	mu_run_test(test_atomic_ptr);
	mu_run_test(test_atomic_st32);
	mu_run_test(test_atomic_ut32);
	mu_run_test(test_atomic_st64);
	mu_run_test(test_atomic_ut64);
	mu_run_test(test_atomic_static_init);
	mu_run_test(test_atomic_concurrency);
	return tests_passed != tests_run;
}

mu_main(all_tests)
