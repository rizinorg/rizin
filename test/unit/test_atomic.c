// SPDX-FileCopyrightText: 2026 Anton Angelov <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util/rz_atomic.h>
#include <rz_util/rz_time.h>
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

#define MSGPASS_ROUNDS 100000

/**
 * Message-passing test:
 *  - a producer writes a non-atomic payload, then publishes it via a RELEASE store to a flag;
 *  - a consumer spins on an ACQUIRE load of the flag and only then reads the payload.
 */
typedef void (*MsgPassStore)(void *flag, int ready);
typedef int (*MsgPassLoad)(void *flag);

typedef struct {
	void *flag;
	MsgPassStore store_release; // pointer to rz_atomic_* store operation (any type)
	MsgPassLoad load_acquire;
	ut32 payload_a;
	ut64 payload_b;
	volatile bool failed;
	volatile bool timed_out;
} MsgPassCtx;

static void *msgpass_producer(void *user) {
	MsgPassCtx *ctx = (MsgPassCtx *)user;
	ut64 deadline = rz_time_now_mono() + 10000000ULL;
	for (int round = 0; round < MSGPASS_ROUNDS; round++) {
		ctx->payload_a = (ut32)round;
		ctx->payload_b = 0xAAAAAAAA00000000ULL | (ut32)round;
		ctx->store_release(ctx->flag, 1);
		while (ctx->load_acquire(ctx->flag) != 0) {
			if (rz_time_now_mono() > deadline) {
				ctx->timed_out = true;
				return NULL;
			}
			// wait for consumer
			rz_th_yield();
		}
	}
	return NULL;
}

static void *msgpass_consumer(void *user) {
	MsgPassCtx *ctx = (MsgPassCtx *)user;
	ut64 deadline = rz_time_now_mono() + 10000000ULL;
	for (int round = 0; round < MSGPASS_ROUNDS; round++) {
		while (ctx->load_acquire(ctx->flag) == 0) {
			if (rz_time_now_mono() > deadline) {
				ctx->timed_out = true;
				return NULL;
			}
			// wait for producer
			rz_th_yield();
		}
		if (ctx->payload_a != (ut32)round || ctx->payload_b != (0xAAAAAAAA00000000ULL | (ut32)round)) {
			ctx->failed = true;
		}
		ctx->store_release(ctx->flag, 0);
	}
	return NULL;
}

static bool msgpass_run(void *flag, MsgPassStore store_release, MsgPassLoad load_acquire, RZ_NONNULL bool *timed_out) {
	MsgPassCtx ctx = { flag, store_release, load_acquire, 0, 0, false, false };

	RzThread *producer = rz_th_new(msgpass_producer, &ctx);
	RzThread *consumer = rz_th_new(msgpass_consumer, &ctx);
	if (!producer || !consumer) {
		return false;
	}

	rz_th_wait(producer);
	rz_th_wait(consumer);
	rz_th_free(producer);
	rz_th_free(consumer);
	*timed_out = ctx.timed_out;
	return !ctx.failed;
}

static void msgpass_store_release_st32(void *flag, int ready) {
	rz_atomic_st32_store((RzAtomicSt32 *)flag, ready, RZ_ATOMIC_RELEASE);
}
static int msgpass_load_acquire_st32(void *flag) {
	return rz_atomic_st32_load((RzAtomicSt32 *)flag, RZ_ATOMIC_ACQUIRE);
}

bool test_atomic_msgpass_st32(void) {
	RzAtomicSt32 flag;
	rz_atomic_st32_init(&flag, 0);
	bool timed_out = false;
	bool ok = msgpass_run(&flag, msgpass_store_release_st32, msgpass_load_acquire_st32, &timed_out);
	rz_atomic_st32_fini(&flag);
	mu_assert_eq(timed_out, false, "producer/consumer did not deadlock");
	mu_assert_eq(ok, true, "payload visible after ACQUIRE load observes RELEASE store");
	mu_end;
}

static void msgpass_store_release_st64(void *flag, int ready) {
	rz_atomic_st64_store((RzAtomicSt64 *)flag, ready, RZ_ATOMIC_RELEASE);
}
static int msgpass_load_acquire_st64(void *flag) {
	return (int)rz_atomic_st64_load((RzAtomicSt64 *)flag, RZ_ATOMIC_ACQUIRE);
}

bool test_atomic_msgpass_st64(void) {
	RzAtomicSt64 flag;
	rz_atomic_st64_init(&flag, 0);
	bool timed_out = false;
	bool ok = msgpass_run(&flag, msgpass_store_release_st64, msgpass_load_acquire_st64, &timed_out);
	rz_atomic_st64_fini(&flag);
	mu_assert_eq(timed_out, false, "producer/consumer did not deadlock");
	mu_assert_eq(ok, true, "payload visible after ACQUIRE load observes RELEASE store");
	mu_end;
}

static int msgpass_ptr_ready_marker;

static void msgpass_store_release_ptr(void *flag, int ready) {
	rz_atomic_ptr_store((RzAtomicPtr *)flag, ready ? &msgpass_ptr_ready_marker : NULL, RZ_ATOMIC_RELEASE);
}
static int msgpass_load_acquire_ptr(void *flag) {
	return rz_atomic_ptr_load((RzAtomicPtr *)flag, RZ_ATOMIC_ACQUIRE) != NULL;
}

bool test_atomic_msgpass_ptr(void) {
	RzAtomicPtr flag;
	rz_atomic_ptr_init(&flag, NULL);
	bool timed_out = false;
	bool ok = msgpass_run(&flag, msgpass_store_release_ptr, msgpass_load_acquire_ptr, &timed_out);
	rz_atomic_ptr_fini(&flag);
	mu_assert_eq(timed_out, false, "producer/consumer did not deadlock");
	mu_assert_eq(ok, true, "payload visible after ACQUIRE load observes RELEASE store");
	mu_end;
}

#define ITERS_PER_THREAD 10000

/**
 * Read-modify-write atomicity test:
 *
 * Every thread modifies the same four counters (one per arithmetic type)
 * with fetch_add, without external synchronization. At the end of the test
 * every counter should equal `n_threads * ITERS_PER_THREAD`.
 */
typedef struct {
	RzAtomicSt32 counter_st32;
	RzAtomicUt32 counter_ut32;
	RzAtomicSt64 counter_st64;
	RzAtomicUt64 counter_ut64;
} CountersCtx;

static void *atomic_test_worker(void *user) {
	CountersCtx *ctx = (CountersCtx *)user;
	for (int i = 0; i < ITERS_PER_THREAD; i++) {
		rz_atomic_st32_fetch_add(&ctx->counter_st32, 1, RZ_ATOMIC_SEQ_CST);
		rz_atomic_ut32_fetch_add(&ctx->counter_ut32, 1, RZ_ATOMIC_SEQ_CST);
		rz_atomic_st64_fetch_add(&ctx->counter_st64, 1, RZ_ATOMIC_SEQ_CST);
		rz_atomic_ut64_fetch_add(&ctx->counter_ut64, 1, RZ_ATOMIC_SEQ_CST);
	}
	return NULL;
}

bool test_atomic_concurrency(void) {
	CountersCtx ctx;
	rz_atomic_st32_init(&ctx.counter_st32, 0);
	rz_atomic_ut32_init(&ctx.counter_ut32, 0);
	rz_atomic_st64_init(&ctx.counter_st64, 0);
	rz_atomic_ut64_init(&ctx.counter_ut64, 0);

	int n_threads = 2 * (int)rz_th_physical_core_number();
	RzThread **threads = RZ_NEWS(RzThread *, n_threads);
	mu_assert_notnull(threads, "RZ_NEWS threads");
	for (int i = 0; i < n_threads; i++) {
		threads[i] = rz_th_new(atomic_test_worker, &ctx);
		mu_assert_notnull(threads[i], "rz_th_new");
	}
	for (int i = 0; i < n_threads; i++) {
		rz_th_wait(threads[i]);
		rz_th_free(threads[i]);
	}
	free(threads);

	ut64 expected = (ut64)n_threads * ITERS_PER_THREAD;
	mu_assert_eq(rz_atomic_st32_load(&ctx.counter_st32, RZ_ATOMIC_SEQ_CST), (st32)expected, "st32 exact count under contention");
	mu_assert_eq(rz_atomic_ut32_load(&ctx.counter_ut32, RZ_ATOMIC_SEQ_CST), (ut32)expected, "ut32 exact count under contention");
	mu_assert_eq(rz_atomic_st64_load(&ctx.counter_st64, RZ_ATOMIC_SEQ_CST), (st64)expected, "st64 exact count under contention");
	mu_assert_eq(rz_atomic_ut64_load(&ctx.counter_ut64, RZ_ATOMIC_SEQ_CST), expected, "ut64 exact count under contention");

	rz_atomic_st32_fini(&ctx.counter_st32);
	rz_atomic_ut32_fini(&ctx.counter_ut32);
	rz_atomic_st64_fini(&ctx.counter_st64);
	rz_atomic_ut64_fini(&ctx.counter_ut64);
	mu_end;
}

/**
 * CAS stress test.
 *
 * Exercises compare_exchange under contention for all six types:
 * 	- St32/Ut32/St64/Ut64 via a retry-loop increment
 *  - Bool as a CAS-spinlock
 *  - Ptr via a lock-free stack push.
 *
 * Every resulting count should equal `n_threads * ITERS_PER_THREAD`.
 */
#define CAS_STRESS_MAX_ATTEMPTS 10000000

typedef struct cas_stress_node_t {
	struct cas_stress_node_t *next;
} CasStressNode;

typedef struct {
	RzAtomicSt32 counter_st32;
	RzAtomicUt32 counter_ut32;
	RzAtomicSt64 counter_st64;
	RzAtomicUt64 counter_ut64;
	RzAtomicPtr stack_head; // A simple lock-free stack

	RzAtomicBool lock; // CAS-based spinlock protecting `unprotected_counter`
	int unprotected_counter;

	volatile bool timed_out;
	volatile bool alloc_failed;
} CasStressCtx;

static void *cas_stress_worker(void *user) {
	CasStressCtx *ctx = (CasStressCtx *)user;
	for (int i = 0; i < ITERS_PER_THREAD; i++) {
		int attempts = 0;
		st32 expected_st32 = rz_atomic_st32_load(&ctx->counter_st32, RZ_ATOMIC_RELAXED);
		while (!rz_atomic_st32_compare_exchange(&ctx->counter_st32, &expected_st32, expected_st32 + 1, RZ_ATOMIC_SEQ_CST)) {
			if (++attempts > CAS_STRESS_MAX_ATTEMPTS) {
				ctx->timed_out = true;
				return NULL;
			}
		}

		attempts = 0;
		ut32 expected_ut32 = rz_atomic_ut32_load(&ctx->counter_ut32, RZ_ATOMIC_RELAXED);
		while (!rz_atomic_ut32_compare_exchange(&ctx->counter_ut32, &expected_ut32, expected_ut32 + 1, RZ_ATOMIC_SEQ_CST)) {
			if (++attempts > CAS_STRESS_MAX_ATTEMPTS) {
				ctx->timed_out = true;
				return NULL;
			}
		}

		attempts = 0;
		st64 expected_st64 = rz_atomic_st64_load(&ctx->counter_st64, RZ_ATOMIC_RELAXED);
		while (!rz_atomic_st64_compare_exchange(&ctx->counter_st64, &expected_st64, expected_st64 + 1, RZ_ATOMIC_SEQ_CST)) {
			if (++attempts > CAS_STRESS_MAX_ATTEMPTS) {
				ctx->timed_out = true;
				return NULL;
			}
		}

		attempts = 0;
		ut64 expected_ut64 = rz_atomic_ut64_load(&ctx->counter_ut64, RZ_ATOMIC_RELAXED);
		while (!rz_atomic_ut64_compare_exchange(&ctx->counter_ut64, &expected_ut64, expected_ut64 + 1, RZ_ATOMIC_SEQ_CST)) {
			if (++attempts > CAS_STRESS_MAX_ATTEMPTS) {
				ctx->timed_out = true;
				return NULL;
			}
		}

		attempts = 0;
		bool expected_lock = false;
		while (!rz_atomic_bool_compare_exchange(&ctx->lock, &expected_lock, true, RZ_ATOMIC_SEQ_CST)) {
			expected_lock = false; // CAS failure sets expected_lock = true, must reset before retrying
			if (++attempts > CAS_STRESS_MAX_ATTEMPTS) {
				ctx->timed_out = true;
				return NULL;
			}
		}
		ctx->unprotected_counter++;
		rz_atomic_bool_store(&ctx->lock, false, RZ_ATOMIC_SEQ_CST);

		CasStressNode *node = RZ_NEW(CasStressNode);
		if (!node) {
			ctx->alloc_failed = true;
			return NULL;
		}
		attempts = 0;
		void *expected_head = rz_atomic_ptr_load(&ctx->stack_head, RZ_ATOMIC_RELAXED);
		do {
			node->next = expected_head;
			if (++attempts > CAS_STRESS_MAX_ATTEMPTS) {
				ctx->timed_out = true;
				free(node);
				return NULL;
			}
		} while (!rz_atomic_ptr_compare_exchange(&ctx->stack_head, &expected_head, node, RZ_ATOMIC_SEQ_CST));
	}
	return NULL;
}

bool test_atomic_cas_stress(void) {
	CasStressCtx ctx = { 0 };
	rz_atomic_st32_init(&ctx.counter_st32, 0);
	rz_atomic_ut32_init(&ctx.counter_ut32, 0);
	rz_atomic_st64_init(&ctx.counter_st64, 0);
	rz_atomic_ut64_init(&ctx.counter_ut64, 0);
	rz_atomic_bool_init(&ctx.lock, false);
	rz_atomic_ptr_init(&ctx.stack_head, NULL);

	int n_threads = 2 * (int)rz_th_physical_core_number();
	RzThread **threads = RZ_NEWS(RzThread *, n_threads);
	mu_assert_notnull(threads, "RZ_NEWS threads");
	for (int i = 0; i < n_threads; i++) {
		threads[i] = rz_th_new(cas_stress_worker, &ctx);
		mu_assert_notnull(threads[i], "rz_th_new");
	}
	for (int i = 0; i < n_threads; i++) {
		rz_th_wait(threads[i]);
		rz_th_free(threads[i]);
	}
	free(threads);

	mu_assert_false(ctx.timed_out, "compare_exchange retry loop did not get stuck");
	mu_assert_false(ctx.alloc_failed, "CasStressNode allocation did not fail");

	ut64 expected = (ut64)n_threads * ITERS_PER_THREAD;
	mu_assert_eq(rz_atomic_st32_load(&ctx.counter_st32, RZ_ATOMIC_SEQ_CST), (st32)expected, "st32 exact count via CAS retry loop");
	mu_assert_eq(rz_atomic_ut32_load(&ctx.counter_ut32, RZ_ATOMIC_SEQ_CST), (ut32)expected, "ut32 exact count via CAS retry loop");
	mu_assert_eq(rz_atomic_st64_load(&ctx.counter_st64, RZ_ATOMIC_SEQ_CST), (st64)expected, "st64 exact count via CAS retry loop");
	mu_assert_eq(rz_atomic_ut64_load(&ctx.counter_ut64, RZ_ATOMIC_SEQ_CST), expected, "ut64 exact count via CAS retry loop");
	mu_assert_eq((ut64)ctx.unprotected_counter, expected, "bool-cas-spinlock-protected counter exact count under contention");

	ut64 n_nodes = 0;
	CasStressNode *node = (CasStressNode *)rz_atomic_ptr_load(&ctx.stack_head, RZ_ATOMIC_SEQ_CST);
	while (node) {
		CasStressNode *next = node->next;
		free(node);
		node = next;
		n_nodes++;
	}
	mu_assert_eq(n_nodes, expected, "ptr-cas treiber stack has exactly one node per push");

	rz_atomic_st32_fini(&ctx.counter_st32);
	rz_atomic_ut32_fini(&ctx.counter_ut32);
	rz_atomic_st64_fini(&ctx.counter_st64);
	rz_atomic_ut64_fini(&ctx.counter_ut64);
	rz_atomic_bool_fini(&ctx.lock);
	rz_atomic_ptr_fini(&ctx.stack_head);
	mu_end;
}

/**
 * Exchange concurrency test:
 *
 * Every thread tries to exchange the value of a global variable, then
 * records the old value in an array. The final recorded sequence, plus
 * the last value should form the set {0, 1, ..., n_threads*ITERS_PER_THREAD}.
 */
typedef struct {
	RzAtomicSt32 exchange_target;
	RzAtomicSt32 next_slot;
	st32 *old_values;
} ExchangeCtx;

typedef struct {
	ExchangeCtx *ctx;
	int thread_index;
} ExchangeWorkerArgs;

static void *exchange_worker(void *user) {
	ExchangeWorkerArgs *args = (ExchangeWorkerArgs *)user;
	ExchangeCtx *ctx = args->ctx;
	for (int i = 0; i < ITERS_PER_THREAD; i++) {
		st32 value = args->thread_index * ITERS_PER_THREAD + i + 1;
		st32 old = rz_atomic_st32_exchange(&ctx->exchange_target, value, RZ_ATOMIC_SEQ_CST);
		st32 slot = rz_atomic_st32_fetch_add(&ctx->next_slot, 1, RZ_ATOMIC_SEQ_CST);
		ctx->old_values[slot] = old;
	}
	return NULL;
}

bool test_atomic_exchange_concurrency(void) {
	ExchangeCtx ctx = { 0 };
	rz_atomic_st32_init(&ctx.exchange_target, 0);
	rz_atomic_st32_init(&ctx.next_slot, 0);

	int n_threads = 2 * (int)rz_th_physical_core_number();
	int n_calls = n_threads * ITERS_PER_THREAD;
	ctx.old_values = RZ_NEWS(st32, n_calls + 1);
	mu_assert_notnull(ctx.old_values, "RZ_NEWS old_values");

	ExchangeWorkerArgs *args = RZ_NEWS(ExchangeWorkerArgs, n_threads);
	mu_assert_notnull(args, "RZ_NEWS args");
	RzThread **threads = RZ_NEWS(RzThread *, n_threads);
	mu_assert_notnull(threads, "RZ_NEWS threads");
	for (int i = 0; i < n_threads; i++) {
		args[i].ctx = &ctx;
		args[i].thread_index = i;
		threads[i] = rz_th_new(exchange_worker, &args[i]);
		mu_assert_notnull(threads[i], "rz_th_new");
	}
	for (int i = 0; i < n_threads; i++) {
		rz_th_wait(threads[i]);
		rz_th_free(threads[i]);
	}
	free(threads);
	free(args);

	ctx.old_values[n_calls] = rz_atomic_st32_load(&ctx.exchange_target, RZ_ATOMIC_SEQ_CST);

	bool *seen = RZ_NEWS0(bool, n_calls + 1);
	mu_assert_notnull(seen, "RZ_NEWS0 seen");
	bool duplicate = false;
	for (int i = 0; i <= n_calls; i++) {
		st32 v = ctx.old_values[i];
		if (v < 0 || v > n_calls || seen[v]) {
			duplicate = true;
			break;
		}
		seen[v] = true;
	}
	mu_assert_false(duplicate, "no old value returned by exchange was handed to two callers");

	bool missing = false;
	for (int i = 0; i <= n_calls; i++) {
		if (!seen[i]) {
			missing = true;
			break;
		}
	}
	mu_assert_false(missing, "every written value was seen as some exchange's old value or survived as final");

	free(seen);
	free(ctx.old_values);
	rz_atomic_st32_fini(&ctx.exchange_target);
	rz_atomic_st32_fini(&ctx.next_slot);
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
	mu_run_test(test_atomic_msgpass_st32);
	mu_run_test(test_atomic_msgpass_st64);
	mu_run_test(test_atomic_msgpass_ptr);
	mu_run_test(test_atomic_concurrency);
	mu_run_test(test_atomic_cas_stress);
	mu_run_test(test_atomic_exchange_concurrency);
	return tests_passed != tests_run;
}

mu_main(all_tests)
