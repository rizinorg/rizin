// SPDX-FileCopyrightText: 2022 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

#define is_equal_bv(x, y)    (!rz_bv_cmp(x, y))
#define is_equal_float(x, y) (!rz_bv_cmp((x)->s, (y)->s))

void print_float(RzFloat *f) {
	char *str = rz_float_as_string(f);
	puts(str);
	free(str);
}

/* TinyCC builds leave SoftFloat's THREAD_LOCAL empty, so floating-point state
 * is process-global and the thread-isolation test does not apply. */
#if !defined(__TINYC__)
typedef struct float_precision_thread_ctx_t {
	RzFloatRPrecision precision;
	RzFloatRPrecision saved;
	RzFloatRPrecision observed;
	RzThreadSemaphore *ready;
	RzThreadSemaphore *release;
	bool set_ok;
	bool restore_ok;
} FloatPrecisionThreadCtx;

static void *float_precision_thread(void *user) {
	FloatPrecisionThreadCtx *ctx = user;
	ctx->saved = rz_float_ext80_get_rounding_precision();
	ctx->set_ok = rz_float_ext80_set_rounding_precision(ctx->precision);
	rz_th_sem_post(ctx->ready);
	rz_th_sem_wait(ctx->release);
	ctx->observed = rz_float_ext80_get_rounding_precision();
	ctx->restore_ok = rz_float_ext80_set_rounding_precision(ctx->saved);
	return NULL;
}

static bool ext80_rounding_precision_thread_local_test(void) {
	RzThreadSemaphore *ready = rz_th_sem_new(0);
	RzThreadSemaphore *release_32 = rz_th_sem_new(0);
	RzThreadSemaphore *release_64 = rz_th_sem_new(0);
	bool semaphores_ok = ready && release_32 && release_64;
	if (!semaphores_ok) {
		rz_th_sem_free(ready);
		rz_th_sem_free(release_32);
		rz_th_sem_free(release_64);
		mu_assert_true(semaphores_ok, "create precision test semaphores");
	}

	FloatPrecisionThreadCtx ctx_32 = {
		.precision = RZ_FLOAT_RPREC_32,
		.ready = ready,
		.release = release_32,
	};
	FloatPrecisionThreadCtx ctx_64 = {
		.precision = RZ_FLOAT_RPREC_64,
		.ready = ready,
		.release = release_64,
	};

	bool main_set_ok = rz_float_ext80_set_rounding_precision(RZ_FLOAT_RPREC_80);
	RzThread *thread_32 = rz_th_new(float_precision_thread, &ctx_32);
	if (!thread_32) {
		rz_th_sem_free(ready);
		rz_th_sem_free(release_32);
		rz_th_sem_free(release_64);
		mu_assert_notnull(thread_32, "create 32-bit precision thread");
	}
	rz_th_sem_wait(ready);

	RzThread *thread_64 = rz_th_new(float_precision_thread, &ctx_64);
	if (!thread_64) {
		rz_th_sem_post(release_32);
		rz_th_wait(thread_32);
		rz_th_free(thread_32);
		rz_th_sem_free(ready);
		rz_th_sem_free(release_32);
		rz_th_sem_free(release_64);
		mu_assert_notnull(thread_64, "create 64-bit precision thread");
	}
	rz_th_sem_wait(ready);

	RzFloatRPrecision main_during_scopes = rz_float_ext80_get_rounding_precision();
	rz_th_sem_post(release_32);
	bool wait_32_ok = rz_th_wait(thread_32);
	rz_th_free(thread_32);
	rz_th_sem_post(release_64);
	bool wait_64_ok = rz_th_wait(thread_64);
	rz_th_free(thread_64);
	RzFloatRPrecision main_after_scopes = rz_float_ext80_get_rounding_precision();

	rz_th_sem_free(ready);
	rz_th_sem_free(release_32);
	rz_th_sem_free(release_64);
	rz_float_ext80_set_rounding_precision(RZ_FLOAT_RPREC_80);

	mu_assert_true(main_set_ok, "set main thread precision");
	mu_assert_true(wait_32_ok && wait_64_ok, "join precision test threads");
	mu_assert_true(ctx_32.set_ok && ctx_64.set_ok, "set worker thread precisions");
	mu_assert_true(ctx_32.restore_ok && ctx_64.restore_ok, "restore worker thread precisions");
	mu_assert_eq(ctx_32.saved, RZ_FLOAT_RPREC_80, "32-bit worker starts with default precision");
	mu_assert_eq(ctx_64.saved, RZ_FLOAT_RPREC_80, "64-bit worker starts with default precision");
	mu_assert_eq(ctx_32.observed, RZ_FLOAT_RPREC_32, "32-bit worker retains its precision");
	mu_assert_eq(ctx_64.observed, RZ_FLOAT_RPREC_64, "64-bit worker retains its precision");
	mu_assert_eq(main_during_scopes, RZ_FLOAT_RPREC_80, "worker scopes do not alter main thread precision");
	mu_assert_eq(main_after_scopes, RZ_FLOAT_RPREC_80, "interleaved restores do not alter main thread precision");
	mu_end;
}
#endif

bool f32_ieee_format_test(void) {
	float val = 1.5f;
	RzFloat *f = rz_float_new_from_f32(val);

	RzBitVector *exp_squashed = rz_float_get_exponent_squashed(f);
	RzBitVector *exp = rz_float_get_exponent(f);
	RzBitVector *mantissa_squashed = rz_float_get_mantissa_squashed(f);
	RzBitVector *mantissa = rz_float_get_mantissa(f);
	RzBitVector *mantissa_stretched = rz_float_get_mantissa_stretched(f);
	bool is_neg = rz_float_is_negative(f);

	// 1.5f, 32-bit float
	mu_assert_streq_free(rz_bv_as_string(f->s), "00111111110000000000000000000000", "string bit value of 32-bit float");

	mu_assert_streq_free(rz_bv_as_string(exp_squashed), "01111111", "string bit value of exponent field only");
	mu_assert_streq_free(rz_bv_as_string(exp), "00000000000000000000000001111111", "string bit value (32-bit) of exponent");

	mu_assert_streq_free(rz_bv_as_string(mantissa_squashed), "10000000000000000000000", "string bit value of mantissa field only");
	mu_assert_streq_free(rz_bv_as_string(mantissa), "00000000010000000000000000000000", "string bit value (32-bit) of mantissa");
	mu_assert_streq_free(rz_bv_as_string(mantissa_stretched), "0000000000000000000000000000000000000000010000000000000000000000",
		"string bit value of mantissa, double the length");

	mu_assert_false(is_neg, "negative sign bit of 32-bit float");

	rz_bv_free(exp_squashed);
	rz_bv_free(exp);
	rz_bv_free(mantissa);
	rz_bv_free(mantissa_squashed);
	rz_bv_free(mantissa_stretched);
	rz_float_free(f);
	mu_end;
}

bool rz_float_detect_spec_test(void) {
	RzFloatFormat format = RZ_FLOAT_IEEE754_BIN_64;
	RzFloat *qnan = rz_float_new_qnan(format);
	RzFloat *pinf = rz_float_new_inf(format, false);
	RzFloat *ninf = rz_float_new_inf(format, true);
	RzFloat *zero = rz_float_new_zero(format, false);
	RzFloat *snan = rz_float_new_snan(format);
	RzFloat *cst = rz_float_new_from_f64(42.0);

	RzFloatSpec qnan_type = rz_float_detect_spec(qnan);
	RzFloatSpec pinf_type = rz_float_detect_spec(pinf);
	RzFloatSpec ninf_type = rz_float_detect_spec(ninf);
	RzFloatSpec zero_type = rz_float_detect_spec(zero);
	RzFloatSpec cst_type = rz_float_detect_spec(cst);
	RzFloatSpec snan_type = rz_float_detect_spec(snan);

	mu_assert_true(qnan_type == RZ_FLOAT_SPEC_QNAN, "detect quiet NaN test");
	mu_assert_true(pinf_type == RZ_FLOAT_SPEC_PINF, "detect positive infinity test");
	mu_assert_true(ninf_type == RZ_FLOAT_SPEC_NINF, "detect negative infinity test");
	mu_assert_true(zero_type == RZ_FLOAT_SPEC_ZERO, "detect zero test");
	mu_assert_true(cst_type == RZ_FLOAT_SPEC_NOT, "detect normal float num test");
	mu_assert_true(snan_type == RZ_FLOAT_SPEC_SNAN, "detect signal NaN test");

	rz_float_free(qnan);
	rz_float_free(pinf);
	rz_float_free(ninf);
	rz_float_free(zero);
	rz_float_free(cst);
	rz_float_free(snan);

	mu_end;
}

bool rz_float_set_from_inf_invalid_format_test(void) {
	RzFloat *f = rz_float_new(RZ_FLOAT_IEEE754_BIN_32);
	mu_assert_notnull(f, "create float for invalid infinity format test");
	rz_bv_set(f->s, 0, true);
	f->r = RZ_FLOAT_IEEE754_DEC_64;

	mu_assert_false(rz_float_set_from_inf(f, false), "reject infinity for an unsupported float format");
	mu_assert_true(rz_bv_get(f->s, 0), "failed infinity conversion leaves the bitvector unchanged");

	rz_float_free(f);
	mu_end;
}

bool f16_ieee_arithmetic_test(void) {
	RzFloat *source = rz_float_new_from_f32(1.0f);
	RzFloat *one = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_16, RZ_FLOAT_RMODE_RNE);
	rz_float_free(source);
	source = rz_float_new_from_f32(2.0f);
	RzFloat *two = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_16, RZ_FLOAT_RMODE_RNE);
	rz_float_free(source);
	source = rz_float_new_from_f32(3.0f);
	RzFloat *three = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_16, RZ_FLOAT_RMODE_RNE);
	rz_float_free(source);
	RzFloat *sum = rz_float_add(one, two, RZ_FLOAT_RMODE_RNE);
	RzFloat *product = rz_float_mul(one, two, RZ_FLOAT_RMODE_RNE);
	RzFloat *quotient = rz_float_div(two, two, RZ_FLOAT_RMODE_RNE);
	RzFloat *root = rz_float_sqrt(one, RZ_FLOAT_RMODE_RNE);
	RzFloat *fma = rz_float_fma(one, two, one, RZ_FLOAT_RMODE_RNE);

	mu_assert_true(rz_float_is_equal(sum, three), "binary16 add");
	mu_assert_true(rz_float_is_equal(product, two), "binary16 multiply");
	mu_assert_true(rz_float_is_equal(quotient, one), "binary16 divide");
	mu_assert_true(rz_float_is_equal(root, one), "binary16 square root");
	mu_assert_true(rz_float_is_equal(fma, three), "binary16 fused multiply-add");

	rz_float_free(fma);
	rz_float_free(root);
	rz_float_free(quotient);
	rz_float_free(product);
	rz_float_free(sum);
	rz_float_free(three);
	rz_float_free(two);
	rz_float_free(one);
	mu_end;
}

bool f32_ieee_add_test(void) {

	RzFloat *f0 = rz_float_new_from_f32(1.5f);

	// no rounding needed 1.5f + 0.25f -> precise result
	RzFloat *f1 = rz_float_new_from_f32(0.25f);
	RzFloat *f2 = rz_float_new_from_f32(1.5f + 0.25f);
	RzFloat *f2_calc = rz_float_add(f0, f1, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(f2->s, f2_calc->s), "test calculating bv value of 1.5f + 0.25f");

	RzFloat *f3 = rz_float_new_from_f32(0.3f);
	RzFloat *f4 = rz_float_new_from_f32(1.5f + 0.3f);
	RzFloat *f4_calc = rz_float_add(f0, f3, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(f4->s, f4_calc->s), "test calculating bv value of 1.5f + 0.3f");

	RzFloat *f5 = rz_float_new_from_f32(1.7f);
	RzFloat *f6 = rz_float_new_from_f32(1.7f + 0.3f);
	RzFloat *f6_calc = rz_float_add(f3, f5, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(f6->s, f6_calc->s), "test calculating bv value of 1.7f + 0.3f");

	RzFloat *f7 = rz_float_new_from_f32(0.3f + 0.25f);
	RzFloat *f7_calc = rz_float_add(f1, f3, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(f7->s, f7_calc->s), "test calculating bv value of 0.25f + 0.3f");

	RzFloat *subf1 = rz_float_new_from_f32(6.8881E-41f);
	RzFloat *subf2 = rz_float_new_from_f32(7.29e-43f);
	RzFloat *subf3 = rz_float_new_from_f32(1.14514f);

	// subf1 + subf2 = 6.961E-41f
	RzFloat *res1 = rz_float_new_from_f32(6.961E-41f);
	RzFloat *res1_calc = rz_float_add(subf1, subf2, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(res1->s, res1_calc->s), "test subnormal add 6.8881E-41f + 7.29e-43f");

	RzFloat *res2 = rz_float_new_from_f32(1.14514f);
	RzFloat *res2_calc = rz_float_add(subf1, subf3, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(res2->s, res2_calc->s), "test subnormal and normal 1.14514f + 6.8881E-41f");

	rz_float_free(f0);
	rz_float_free(f1);
	rz_float_free(f2);
	rz_float_free(f2_calc);
	rz_float_free(f3);
	rz_float_free(f4);
	rz_float_free(f4_calc);
	rz_float_free(f5);
	rz_float_free(f6);
	rz_float_free(f6_calc);
	rz_float_free(f7);
	rz_float_free(f7_calc);
	rz_float_free(subf1);
	rz_float_free(subf2);
	rz_float_free(subf3);
	rz_float_free(res1);
	rz_float_free(res1_calc);
	rz_float_free(res2);
	rz_float_free(res2_calc);

	mu_end;
}

bool f32_ieee_sub_test(void) {
	RzFloat *f0 = rz_float_new_from_f32(1.5f);

	// no rounding needed 1.5f + 0.25f -> precise result
	RzFloat *f1 = rz_float_new_from_f32(0.25f);
	RzFloat *f2 = rz_float_new_from_f32(1.5f - 0.25f);
	RzFloat *f2_calc = rz_float_sub(f0, f1, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(f2->s, f2_calc->s), "test calculating bv value of 1.5f - 0.25f");

	RzFloat *f3 = rz_float_new_from_f32(1.3f);
	RzFloat *f4 = rz_float_new_from_f32(1.7f);
	RzFloat *f5 = rz_float_new_from_f32((float)1.3 - (float)1.7);
	RzFloat *f5_calc = rz_float_sub(f3, f4, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(f5->s, f5_calc->s), "test calculating bv value of 1.3f - 1.7f");
	RzFloat *f6 = rz_float_new_from_f32((float)1.7 - (float)1.3);
	RzFloat *f6_calc = rz_float_sub(f4, f3, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(f6->s, f6_calc->s), "test calculating bv value of 1.7f - 1.3f");

	RzFloat *f7 = rz_float_new_from_f32(0.3f);
	RzFloat *f8 = rz_float_new_from_f32(1.5f - 0.3f);
	RzFloat *f8_calc = rz_float_sub(f0, f7, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(f8->s, f8_calc->s), "test calculating bv value of 1.5f - 0.3f");

	RzFloat *subf1 = rz_float_new_from_f32(6.8881E-41f);
	RzFloat *subf2 = rz_float_new_from_f32(7.29e-43f);
	RzFloat *subf3 = rz_float_new_from_f32(1.14514f);

	// subf1 + subf2 = 6.961E-41f
	RzFloat *res1 = rz_float_new_from_f32(6.8152E-41f);
	RzFloat *res1_calc = rz_float_sub(subf1, subf2, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(res1->s, res1_calc->s), "test subnormal add 6.8881E-41f - 7.29e-43f");

	RzFloat *res2 = rz_float_new_from_f32(1.14514f);
	RzFloat *res2_calc = rz_float_sub(subf3, subf1, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(res2->s, res2_calc->s), "test subnormal and normal 1.14514f - 6.8881E-41f");

	rz_float_free(f0);
	rz_float_free(f1);
	rz_float_free(f2);
	rz_float_free(f2_calc);
	rz_float_free(f3);
	rz_float_free(f4);
	rz_float_free(f5);
	rz_float_free(f5_calc);
	rz_float_free(f6);
	rz_float_free(f6_calc);
	rz_float_free(f7);
	rz_float_free(f8);
	rz_float_free(f8_calc);
	rz_float_free(subf1);
	rz_float_free(subf2);
	rz_float_free(subf3);
	rz_float_free(res1);
	rz_float_free(res1_calc);
	rz_float_free(res2);
	rz_float_free(res2_calc);
	mu_end;
}

bool f32_ieee_mul_test(void) {
	RzFloat *f1 = rz_float_new_from_f32(11.1f);
	RzFloat *f2 = rz_float_new_from_f32(2.37f);
	RzFloat *f1f2 = rz_float_new_from_f32(26.307f);
	RzFloat *calc_f1f2 = rz_float_mul(f1, f2, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(f1f2->s, calc_f1f2->s), "Compare Mul of 11.1 * 2.37 == 26.307 ?");

	RzFloat *subf1 = rz_float_new_from_f32(4.555041E-39f);
	RzFloat *subf2 = rz_float_new_from_f32(2.350989E-39f);
	RzFloat *f2subf1 = rz_float_new_from_f32(1.0795446E-38f);
	RzFloat *calc_f2subf1 = rz_float_mul(subf1, f2, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(f2subf1->s, calc_f2subf1->s), "Normal * Sub-normal");

	RzFloat *subf1subf2 = rz_float_new_from_f32(0.0f);
	RzFloat *calc_subf1subf2 = rz_float_mul(subf1, subf2, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(subf1subf2->s, calc_subf1subf2->s), "Sub-normal * Sub-normal");

	rz_float_free(f1);
	rz_float_free(f2);
	rz_float_free(f1f2);
	rz_float_free(calc_f1f2);
	rz_float_free(subf1);
	rz_float_free(subf2);
	rz_float_free(f2subf1);
	rz_float_free(calc_f2subf1);
	rz_float_free(subf1subf2);
	rz_float_free(calc_subf1subf2);
	mu_end;
}

bool f32_ieee_div_test(void) {
	RzFloat *f1 = rz_float_new_from_f32(11.1f);
	RzFloat *f2 = rz_float_new_from_f32(2.37f);
	RzFloat *div1 = rz_float_new_from_f32(4.6835446f);
	RzFloat *calc_div1 = rz_float_div(f1, f2, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(div1->s, calc_div1->s), "Compare Div of 11.1 / 2.37 == 4.6835446 ?");

	RzFloat *f3 = rz_float_new_from_f32(1111.1f);
	RzFloat *div2 = rz_float_new_from_f32(2.1330214E-3f);
	RzFloat *calc_div2 = rz_float_div(f2, f3, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(div2->s, calc_div2->s), "Div 2.37 / 1111.1 == 2.1330214E-3 ?");

	RzFloat *subf1 = rz_float_new_from_f32(4.555041E-39f);
	RzFloat *subf2 = rz_float_new_from_f32(2.350989E-39f);
	RzFloat *div3 = rz_float_new_from_f32(1.9374998f);
	RzFloat *calc_div3 = rz_float_div(subf1, subf2, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(div3->s, calc_div3->s), "Div sub-normal test 1");

	RzFloat *div4 = rz_float_new_from_f32(0.5161291f);
	RzFloat *calc_div4 = rz_float_div(subf2, subf1, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_bv(div4->s, calc_div4->s), "Div sub-normal test 2");

	rz_float_free(f1);
	rz_float_free(f2);
	rz_float_free(div1);
	rz_float_free(calc_div1);
	rz_float_free(f3);
	rz_float_free(div2);
	rz_float_free(calc_div2);
	rz_float_free(subf1);
	rz_float_free(subf2);
	rz_float_free(div3);
	rz_float_free(div4);
	rz_float_free(calc_div3);
	rz_float_free(calc_div4);
	mu_end;
}

bool f32_ieee_neg_test(void) {
	RzFloat *f0 = rz_float_new_from_f32(0.0f);
	RzFloat *nf0 = rz_float_new_from_f32(-0.0f);
	RzFloat *calc_negf0 = rz_float_neg(f0);
	mu_assert_true(is_equal_bv(nf0->s, calc_negf0->s), "Negating float 0.0 failed.");

	RzFloat *d0 = rz_float_new_from_f64(0.0);
	RzFloat *nd0 = rz_float_new_from_f64(-0.0);
	RzFloat *calc_negd0 = rz_float_neg(d0);
	mu_assert_true(is_equal_bv(nd0->s, calc_negd0->s), "Negating double 0.0 failed.");

	RzFloat *l0 = rz_float_new_from_f80(0.0);
	RzFloat *nl0 = rz_float_new_from_f80(-0.0);
	RzFloat *calc_negl0 = rz_float_neg(l0);
	mu_assert_true(is_equal_bv(nl0->s, calc_negl0->s), "Negating 80bit 0.0 failed.");

	RzFloat *inf32 = rz_float_new_from_f32(F32_PINF);
	RzFloat *ninf32 = rz_float_new_from_f32(F32_NINF);
	RzFloat *calc_neginf32 = rz_float_neg(inf32);
	mu_assert_true(is_equal_bv(ninf32->s, calc_neginf32->s), "Negating float inf failed.");

	RzFloat *inf64 = rz_float_new_from_f64(F64_PINF);
	RzFloat *ninf64 = rz_float_new_from_f64(F64_NINF);
	RzFloat *calc_neginf64 = rz_float_neg(inf64);
	mu_assert_true(is_equal_bv(ninf64->s, calc_neginf64->s), "Negating double inf failed.");

	RzFloat *inf80 = rz_float_new_from_f80(F80_PINF);
	RzFloat *ninf80 = rz_float_new_from_f80(F80_NINF);
	RzFloat *calc_neginf80 = rz_float_neg(inf80);
	mu_assert_true(is_equal_bv(ninf80->s, calc_neginf80->s), "Negating 80bit inf failed.");

	rz_float_free(f0);
	rz_float_free(nf0);
	rz_float_free(calc_negf0);
	rz_float_free(d0);
	rz_float_free(nd0);
	rz_float_free(calc_negd0);
	rz_float_free(l0);
	rz_float_free(nl0);
	rz_float_free(calc_negl0);
	rz_float_free(inf32);
	rz_float_free(ninf32);
	rz_float_free(calc_neginf32);
	rz_float_free(inf64);
	rz_float_free(ninf64);
	rz_float_free(calc_neginf64);
	rz_float_free(inf80);
	rz_float_free(ninf80);
	rz_float_free(calc_neginf80);
	mu_end;
}

bool rz_float_trunc_test(void) {
	RzFloat *f1 = rz_float_new_from_f32(1.111f);
	RzFloat *f2 = rz_float_new_from_f32(234.12345f);
	RzFloat *f3 = rz_float_new_from_f32(2.9998f);
	RzFloat *f4 = rz_float_new_from_f32(0.9754f);
	RzFloat *f5 = rz_float_new_from_f32(3.4028236E25f);

	RzFloat *expect1 = rz_float_new_from_f32(1.0f);
	RzFloat *expect2 = rz_float_new_from_f32(234.0f);
	RzFloat *expect3 = rz_float_new_from_f32(2.0f);
	RzFloat *expect4 = rz_float_new_from_f32(0.0f);
	RzFloat *expect5 = rz_float_new_from_f32(3.4028236E25f);

	RzFloat *trunc1 = rz_float_trunc(f1);
	RzFloat *trunc2 = rz_float_trunc(f2);
	RzFloat *trunc3 = rz_float_trunc(f3);
	RzFloat *trunc4 = rz_float_trunc(f4);
	RzFloat *trunc5 = rz_float_trunc(f5);

	mu_assert_true(is_equal_bv(expect1->s, trunc1->s), "Truncate Test 1");
	mu_assert_true(is_equal_bv(expect2->s, trunc2->s), "Truncate Test 2");
	mu_assert_true(is_equal_bv(expect3->s, trunc3->s), "Truncate Test 3");
	mu_assert_true(is_equal_bv(expect4->s, trunc4->s), "Truncate Test 4");
	mu_assert_true(is_equal_bv(expect5->s, trunc5->s), "Truncate Test 5");

	rz_float_free(f1);
	rz_float_free(f2);
	rz_float_free(f3);
	rz_float_free(f4);
	rz_float_free(f5);

	rz_float_free(expect1);
	rz_float_free(expect2);
	rz_float_free(expect3);
	rz_float_free(expect4);
	rz_float_free(expect5);

	rz_float_free(trunc1);
	rz_float_free(trunc2);
	rz_float_free(trunc3);
	rz_float_free(trunc4);
	rz_float_free(trunc5);

	mu_end;
}

bool rz_float_abs_test(void) {
	RzFloat *pf = rz_float_new_from_f32(+1.1123f);
	RzFloat *nf = rz_float_new_from_f32(-1.1123f);
	RzFloat *pf_abs = rz_float_abs(pf);
	RzFloat *nf_abs = rz_float_abs(nf);

	mu_assert_true(is_equal_bv(pf->s, pf_abs->s), "make abs test for positive");
	mu_assert_true(is_equal_bv(nf_abs->s, pf->s), "make abs test for negative");

	rz_float_free(pf);
	rz_float_free(nf);
	rz_float_free(pf_abs);
	rz_float_free(nf_abs);
	mu_end;
}

bool rz_float_new_from_hex_test() {
	RzFloat *hex1 = rz_float_new_from_ut32_as_f32(0xC00007EF);
	RzFloat *expect1 = rz_float_new_from_f32(-2.0004842f);
	RzFloat *hex2 = rz_float_new_from_ut32_as_f32(0x3DFFF7BF);
	RzFloat *expect2 = rz_float_new_from_f32(0.12498426f);

	mu_assert_true(is_equal_float(hex1, expect1), "new from hex 1");
	mu_assert_true(is_equal_float(hex2, expect2), "new from hex 1");

	rz_float_free(hex1);
	rz_float_free(expect1);
	rz_float_free(hex2);
	rz_float_free(expect2);

	mu_end;
}

bool f32_ieee_fma_test(void) {
	RzFloat *a1, *b1, *c1, *expect1, *z1;
	a1 = rz_float_new_from_ut32_as_f32(0x2B6C2D9D);
	b1 = rz_float_new_from_ut32_as_f32(0xCB800000);
	c1 = rz_float_new_from_ut32_as_f32(0x4C440D9E);
	expect1 = rz_float_new_from_ut32_as_f32(0x4C440D9E);
	z1 = rz_float_fma(a1, b1, c1, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(expect1, z1), "Fused Mul Add test 1");

	RzFloat *a2, *b2, *c2, *expect2, *z2;
	a2 = rz_float_new_from_ut32_as_f32(0xBD0134F8);
	b2 = rz_float_new_from_ut32_as_f32(0x3F7FFFFE);
	c2 = rz_float_new_from_ut32_as_f32(0xC1C800D3);
	expect2 = rz_float_new_from_ut32_as_f32(0xC1C8416D);
	z2 = rz_float_fma(a2, b2, c2, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(expect2, z2), "Fused Mul Add test 2");

	RzFloat *a3, *b3, *c3, *expect3, *z3;
	a3 = rz_float_new_from_ut32_as_f32(0x6F7FFF7C);
	b3 = rz_float_new_from_ut32_as_f32(0x3F1DD0B8);
	c3 = rz_float_new_from_ut32_as_f32(0x81000000);
	expect3 = rz_float_new_from_ut32_as_f32(0x6F1DD067);
	z3 = rz_float_fma(a3, b3, c3, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(expect3, z3), "Fused Mul Add test 3");

	RzFloat *a4, *b4, *c4, *expect4, *z4;
	a4 = rz_float_new_from_f32(-1.5f);
	b4 = rz_float_new_from_f32(2.0f);
	c4 = rz_float_new_from_f32(4.0f);
	expect4 = rz_float_new_from_f32(1.0f);
	z4 = rz_float_fma(a4, b4, c4, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(expect4, z4), "Fused Mul Add test 4");

	rz_float_free(a1);
	rz_float_free(b1);
	rz_float_free(c1);
	rz_float_free(z1);
	rz_float_free(expect1);

	rz_float_free(a2);
	rz_float_free(b2);
	rz_float_free(c2);
	rz_float_free(z2);
	rz_float_free(expect2);

	rz_float_free(a3);
	rz_float_free(b3);
	rz_float_free(c3);
	rz_float_free(z3);
	rz_float_free(expect3);

	rz_float_free(a4);
	rz_float_free(b4);
	rz_float_free(c4);
	rz_float_free(z4);
	rz_float_free(expect4);
	mu_end;
}

bool f32_ieee_round_test(void) {
	RzFloat *a = rz_float_new_from_ut32_as_f32(0xC00007EF);
	RzFloat *b = rz_float_new_from_ut32_as_f32(0x3DFFF7BF);

	RzFloat *expect_rne_rna_rtp_rtz = rz_float_new_from_ut32_as_f32(0xBFF01062);
	RzFloat *expect_rtn = rz_float_new_from_ut32_as_f32(0xBFF01063);

	RzFloat *rne = rz_float_add(a, b, RZ_FLOAT_RMODE_RNE);
	RzFloat *rna = rz_float_add(a, b, RZ_FLOAT_RMODE_RNA);
	RzFloat *rtp = rz_float_add(a, b, RZ_FLOAT_RMODE_RTP);
	RzFloat *rtn = rz_float_add(a, b, RZ_FLOAT_RMODE_RTN);
	RzFloat *rtz = rz_float_add(a, b, RZ_FLOAT_RMODE_RTZ);

	mu_assert_true(is_equal_float(rne, expect_rne_rna_rtp_rtz), "RNE test");
	mu_assert_true(is_equal_float(rna, expect_rne_rna_rtp_rtz), "RNA test");
	mu_assert_true(is_equal_float(rtp, expect_rne_rna_rtp_rtz), "RTP test");
	mu_assert_true(is_equal_float(rtz, expect_rne_rna_rtp_rtz), "RTZ test");
	mu_assert_true(is_equal_float(rtn, expect_rtn), "RTN test");

	rz_float_free(rne);
	rz_float_free(rna);
	rz_float_free(rtp);
	rz_float_free(rtz);
	rz_float_free(rtn);
	rz_float_free(expect_rne_rna_rtp_rtz);
	rz_float_free(expect_rtn);
	rz_float_free(a);
	rz_float_free(b);
	mu_end;
}

bool f32_ieee_sqrt_test(void) {
	RzFloat *a1, *z1, *expect1;
	a1 = rz_float_new_from_f32(4.0f);
	expect1 = rz_float_new_from_f32(2.0f);
	z1 = rz_float_sqrt(a1, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(z1, expect1), "test sqrt 1");
	rz_float_free(a1);
	rz_float_free(z1);
	rz_float_free(expect1);

	RzFloat *a2, *z2, *expect2;
	a2 = rz_float_new_from_f32(0.0144f);
	expect2 = rz_float_new_from_f32(0.12f);
	z2 = rz_float_sqrt(a2, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(z2, expect2), "test sqrt 2");
	rz_float_free(a2);
	rz_float_free(z2);
	rz_float_free(expect2);

	RzFloat *a3, *z3, *expect3;
	a3 = rz_float_new_from_f32(42.0f);
	expect3 = rz_float_new_from_f32(6.480740547180176f);
	z3 = rz_float_sqrt(a3, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(z3, expect3), "test sqrt 3");
	rz_float_free(a3);
	rz_float_free(z3);
	rz_float_free(expect3);
	mu_end;
}

bool f32_ieee_special_num_test(void) {
	// TODO : consider NaN in more cases and don't forget sign.
	RzFloat *nan = rz_float_new_qnan(RZ_FLOAT_IEEE754_BIN_32);
	RzFloat *pinf = rz_float_new_inf(RZ_FLOAT_IEEE754_BIN_32, false);
	RzFloat *ninf = rz_float_new_inf(RZ_FLOAT_IEEE754_BIN_32, true);
	RzFloat *zero = rz_float_new_zero(RZ_FLOAT_IEEE754_BIN_32, false);
	RzFloat *cst_num = rz_float_new_from_f32(2.0f);

	// Basic Operations
	// 1. Add
	RzFloat *add1 = rz_float_add(nan, cst_num, RZ_FLOAT_RMODE_RNE);
	RzFloat *add2 = rz_float_add(pinf, cst_num, RZ_FLOAT_RMODE_RNE);
	RzFloat *add3 = rz_float_add(nan, pinf, RZ_FLOAT_RMODE_RNE);
	RzFloat *add4 = rz_float_add(pinf, ninf, RZ_FLOAT_RMODE_RNE);
	RzFloat *add5 = rz_float_add(zero, cst_num, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_float_is_nan(add1), "Add NaN and Const");
	mu_assert_true(rz_float_is_inf(add2), "Add Inf and Const");
	mu_assert_true(rz_float_is_nan(add3), "Add NaN and Inf");
	mu_assert_true(rz_float_is_nan(add4), "Add +Inf and -Inf");
	mu_assert_true(is_equal_float(add5, cst_num), "Add 0 and Const");

	rz_float_free(add1);
	rz_float_free(add2);
	rz_float_free(add3);
	rz_float_free(add4);
	rz_float_free(add5);

	// 2. Sub
	RzFloat *sub1 = rz_float_sub(nan, cst_num, RZ_FLOAT_RMODE_RNE);
	RzFloat *sub2 = rz_float_sub(pinf, cst_num, RZ_FLOAT_RMODE_RNE);
	RzFloat *sub3 = rz_float_sub(nan, pinf, RZ_FLOAT_RMODE_RNE);
	RzFloat *sub4 = rz_float_sub(ninf, ninf, RZ_FLOAT_RMODE_RNE);
	RzFloat *sub5 = rz_float_sub(cst_num, zero, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_float_is_nan(sub1), "Sub NaN and Const");
	mu_assert_true(rz_float_is_inf(sub2), "Sub Inf and Const");
	mu_assert_true(rz_float_is_nan(sub3), "Sub NaN and Inf");
	mu_assert_true(rz_float_is_nan(sub4), "Sub +Inf and +Inf");
	mu_assert_true(is_equal_float(sub5, cst_num), "Sub Const and 0");

	rz_float_free(sub1);
	rz_float_free(sub2);
	rz_float_free(sub3);
	rz_float_free(sub4);
	rz_float_free(sub5);

	// 3. MUL
	RzFloat *mul1 = rz_float_mul(nan, cst_num, RZ_FLOAT_RMODE_RNE);
	RzFloat *mul2 = rz_float_mul(pinf, cst_num, RZ_FLOAT_RMODE_RNE);
	RzFloat *mul3 = rz_float_mul(zero, cst_num, RZ_FLOAT_RMODE_RNE);
	RzFloat *mul4 = rz_float_mul(pinf, zero, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_float_is_nan(mul1), "Mul NaN and Const");
	mu_assert_true(rz_float_is_inf(mul2), "Mul Inf and Const");
	mu_assert_true(is_equal_float(mul3, zero), "Mul Zero and Const");
	mu_assert_true(rz_float_is_nan(mul4), "Mul +Inf and 0");

	rz_float_free(mul1);
	rz_float_free(mul2);
	rz_float_free(mul3);
	rz_float_free(mul4);

	// 4. DIV
	RzFloat *div1 = rz_float_div(pinf, cst_num, RZ_FLOAT_RMODE_RNE);
	RzFloat *div2 = rz_float_div(pinf, ninf, RZ_FLOAT_RMODE_RNE);
	RzFloat *div3 = rz_float_div(zero, zero, RZ_FLOAT_RMODE_RNE);
	RzFloat *div4 = rz_float_div(zero, cst_num, RZ_FLOAT_RMODE_RNE);
	RzFloat *div5 = rz_float_div(cst_num, zero, RZ_FLOAT_RMODE_RNE);
	RzFloat *div6 = rz_float_div(cst_num, pinf, RZ_FLOAT_RMODE_RNE);

	mu_assert_true(rz_float_is_inf(div1), "Inf / Non-inf => Inf ");
	mu_assert_true(rz_float_is_nan(div2) && (div2->exception & RZ_FLOAT_E_INVALID_OP),
		"Inf / Inf => invalid");
	mu_assert_true(rz_float_is_nan(div3) && (div3->exception & RZ_FLOAT_E_INVALID_OP),
		"0 / 0 => invalid");
	mu_assert_true(is_equal_float(div4, zero), "0 / Non-zero => 0");
	mu_assert_true(rz_float_is_inf(div5), "Non-zero / 0 => Inf");
	mu_assert_true(is_equal_float(div6, zero), "Non-inf / Inf => zero");

	rz_float_free(div1);
	rz_float_free(div2);
	rz_float_free(div3);
	rz_float_free(div4);
	rz_float_free(div5);
	rz_float_free(div6);

	rz_float_free(cst_num);
	rz_float_free(zero);
	rz_float_free(nan);
	rz_float_free(pinf);
	rz_float_free(ninf);
	mu_end;
}

bool f32_ieee_rem_test(void) {
	/* mod(x, y) = x - round(x/y, RNE) * y */

	/* This test should return a different result in mod. */
	RzFloat *a1 = rz_float_new_from_f32(4.0f);
	RzFloat *b1 = rz_float_new_from_f32(1.5f);
	RzFloat *expect1 = rz_float_new_from_f32(-0.5f);
	/* quot = x/y = 4.0/1.5 = 2.666...
	 * rounded_quot (RNE) = 3
	 */
	RzFloat *rem1 = rz_float_rem(a1, b1, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(rem1, expect1), "rem test 1");
	rz_float_free(a1);
	rz_float_free(b1);
	rz_float_free(expect1);
	rz_float_free(rem1);

	RzFloat *a2 = rz_float_new_from_ut32_as_f32(0xCBF83FFF);
	RzFloat *b2 = rz_float_new_from_ut32_as_f32(0x44801003);
	RzFloat *expect2 = rz_float_new_from_ut32_as_f32(0xC3F52F40);
	RzFloat *rem2 = rz_float_rem(a2, b2, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(rem2, expect2), "rem test 2");
	rz_float_free(a2);
	rz_float_free(b2);
	rz_float_free(expect2);
	rz_float_free(rem2);

	/* This test should return a different result in mod. */
	RzFloat *a3 = rz_float_new_from_ut32_as_f32(0xCBF83FFF);
	RzFloat *b3 = rz_float_new_from_ut32_as_f32(0x44800FF0);
	RzFloat *expect3 = rz_float_new_from_ut32_as_f32(0x43E63BC0);
	/* quot = x/y = -32538622.0/1024.498046875 = -31760.550543997346
	 * rounded_quot (RNE) = -31761
	 */
	RzFloat *rem3 = rz_float_rem(a3, b3, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(rem3, expect3), "rem test 3");
	rz_float_free(a3);
	rz_float_free(b3);
	rz_float_free(expect3);
	rz_float_free(rem3);

	RzFloat *a4 = rz_float_new_from_ut32_as_f32(0x3F7FFF3F);
	RzFloat *b4 = rz_float_new_from_ut32_as_f32(0x957CE0B6);
	RzFloat *expect4 = rz_float_new_from_ut32_as_f32(0x145F53B0);
	RzFloat *rem4 = rz_float_rem(a4, b4, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(rem4, expect4), "rem test 4");
	rz_float_free(a4);
	rz_float_free(b4);
	rz_float_free(expect4);
	rz_float_free(rem4);

	mu_end;
}

bool f32_ieee_mod_test(void) {
	/* mod(x, y) = x - round(x/y, RTZ) * y */

	/* This test should return a different result in rem. */
	RzFloat *a1 = rz_float_new_from_f32(4.0f);
	RzFloat *b1 = rz_float_new_from_f32(1.5f);
	RzFloat *expect1 = rz_float_new_from_f32(1.0f);
	/* quot = x/y = 4.0/1.5 = 2.666...
	 * rounded_quot (RTZ) = 2
	 */
	RzFloat *rem1 = rz_float_mod(a1, b1, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(rem1, expect1), "rem test 1");
	rz_float_free(a1);
	rz_float_free(b1);
	rz_float_free(expect1);
	rz_float_free(rem1);

	RzFloat *a2 = rz_float_new_from_ut32_as_f32(0xCBF83FFF);
	RzFloat *b2 = rz_float_new_from_ut32_as_f32(0x44801003);
	RzFloat *expect2 = rz_float_new_from_ut32_as_f32(0xC3F52F40);
	RzFloat *rem2 = rz_float_mod(a2, b2, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(rem2, expect2), "rem test 2");
	rz_float_free(a2);
	rz_float_free(b2);
	rz_float_free(expect2);
	rz_float_free(rem2);

	/* This test should return a different result in rem. */
	RzFloat *a3 = rz_float_new_from_ut32_as_f32(0xCBF83FFF);
	RzFloat *b3 = rz_float_new_from_ut32_as_f32(0x44801002);
	RzFloat *expect3 = rz_float_new_from_ut32_as_f32(0xC3F71F80);
	/* quot = x/y = -32538622.0/1024.498046875 = -31760.550543997346
	 * rounded_quot (RTZ) = -31760
	 */
	RzFloat *rem3 = rz_float_mod(a3, b3, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(rem3, expect3), "rem test 3");
	rz_float_free(a3);
	rz_float_free(b3);
	rz_float_free(expect3);
	rz_float_free(rem3);

	RzFloat *a4 = rz_float_new_from_ut32_as_f32(0x3F7FFF3F);
	RzFloat *b4 = rz_float_new_from_ut32_as_f32(0x957CE0B6);
	RzFloat *expect4 = rz_float_new_from_ut32_as_f32(0x145F53B0);
	RzFloat *rem4 = rz_float_mod(a4, b4, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(is_equal_float(rem4, expect4), "rem test 4");
	rz_float_free(a4);
	rz_float_free(b4);
	rz_float_free(expect4);
	rz_float_free(rem4);

	mu_end;
}

bool float_load_from_bitvector(void) {
	RzBitVector *bv = rz_bv_new_from_ut64(32, 0x3fc00000);
	RzFloat *f0 = rz_float_new_from_bv(bv);
	rz_bv_free(bv);

	RzFloat *f1 = rz_float_new_from_f32(1.5f);
	mu_assert_true(is_equal_bv(f0->s, f1->s), "test load from RzBitVector");

	rz_float_free(f0);
	rz_float_free(f1);
	mu_end;
}

bool float_print_num(void) {
	RzBitVector *bv16 = rz_bv_new_from_ut64(16, 0x3e00);
	RzFloat *f16 = rz_float_new_from_bv(bv16);
	rz_bv_free(bv16);
	mu_assert_streq_free(rz_float_as_hex_string(f16, true), "0x3e00", "float16 hex value");
	mu_assert_streq_free(rz_float_as_string(f16), "+01111|1000000000", "float16 bit value");
	mu_assert_streq_free(rz_float_as_dec_string(f16), "1.5", "float16 numeric value");
	rz_float_free(f16);

	RzFloat *f32 = rz_float_new_from_f32(4.123f);
	mu_assert_streq_free(rz_float_as_hex_string(f32, true), "0x4083ef9e", "float32 hex value");
	mu_assert_streq_free(rz_float_as_string(f32), "+10000001|00000111110111110011110", "float32 bit value");
	mu_assert_streq_free(rz_float_as_dec_string(f32), "4.123", "float32 numeric value");
	rz_float_free(f32);

	RzFloat *f64 = rz_float_new_from_f64(1.55678);
	mu_assert_streq_free(rz_float_as_hex_string(f64, true), "0x3ff8e892253111f1", "float64 hex value");
	mu_assert_streq_free(rz_float_as_string(f64), "+01111111111|1000111010001001001000100101001100010001000111110001", "float64 bit value");
	mu_assert_streq_free(rz_float_as_dec_string(f64), "1.55678", "float64 numeric value");
	rz_float_free(f64);

	RzFloat *f80 = rz_float_new_from_f80(13.0335l);
	// Need the check since 80-bit long double is an x86 speciality and MSVC ignores it.
#if (__i386__ || __x86_64__) && !__WINDOWS__
	mu_assert_streq_free(rz_float_as_hex_string(f80, true), "0x4002d089374bc6a7ef9e", "float80 hex value");
	mu_assert_streq_free(rz_float_as_string(f80), "+100000000000010|1101000010001001001101110100101111000110101001111110111110011110", "float80 bit value");
#else
	char *str = rz_float_as_hex_string(f80, true);
	if (str && strlen(str) == 22) {
		// Mask away anything beyond 64-bit influence because it differs between sparc and arm for example.
		memset(str + 18, 'x', 4);
	}
	mu_assert_streq_free(str, "0x4002d089374bc6a7xxxx", "float80 hex value");
	str = rz_float_as_string(f80);
	if (str && strlen(str) == 81) {
		// Mask away anything beyond 64-bit influence because it differs between sparc and arm for example.
		memset(str + 60, 'x', 81 - 60);
	}
	mu_assert_streq_free(str, "+100000000000010|1101000010001001001101110100101111000110101xxxxxxxxxxxxxxxxxxxxx", "float80 bit value");
#endif
	mu_assert_streq_free(rz_float_as_dec_string(f80), "13.0335", "float80 numeric value");
	rz_float_free(f80);

	RzFloat *f128 = rz_float_new_from_f128(3.125);
	mu_assert_streq_free(rz_float_as_hex_string(f128, true), "0x40009000000000000000000000000000", "float128 hex value");
	mu_assert_streq_free(rz_float_as_string(f128), "+100000000000000|1001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "float128 bit value");
	mu_assert_streq_free(rz_float_as_dec_string(f128), "3.125", "float128 numeric value");
	rz_float_free(f128);

	RzFloat *tmp = rz_float_new_zero(RZ_FLOAT_IEEE754_BIN_32, false);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "0.0", "float32 zero");
	rz_float_free(tmp);

	tmp = rz_float_new_inf(RZ_FLOAT_IEEE754_BIN_32, false);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "+inf", "float32 +inf");
	rz_float_free(tmp);

	tmp = rz_float_new_inf(RZ_FLOAT_IEEE754_BIN_32, true);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "-inf", "float32 -inf");
	rz_float_free(tmp);

	tmp = rz_float_new_qnan(RZ_FLOAT_IEEE754_BIN_32);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "nan", "float32 qnan");
	rz_float_free(tmp);

	tmp = rz_float_new_snan(RZ_FLOAT_IEEE754_BIN_32);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "nan", "float32 snan");
	rz_float_free(tmp);

	tmp = rz_float_new_from_f32(F32_NAN);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "nan", "float32 nan");
	rz_float_free(tmp);

	tmp = rz_float_new_from_f64(F64_NAN);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "nan", "float64 nan");
	rz_float_free(tmp);

	tmp = rz_float_new_from_f80(F128_NAN);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "nan", "float80 nan");
	rz_float_free(tmp);

	tmp = rz_float_new_from_f128(F128_NAN);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "nan", "float128 nan");
	rz_float_free(tmp);

	tmp = rz_float_new_from_f32(F32_PINF);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "+inf", "float32 +inf");
	rz_float_free(tmp);

	tmp = rz_float_new_from_f64(F64_PINF);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "+inf", "float64 +inf");
	rz_float_free(tmp);

	tmp = rz_float_new_from_f80(F128_PINF);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "+inf", "float80 +inf");
	rz_float_free(tmp);

	tmp = rz_float_new_from_f128(F128_PINF);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "+inf", "float128 +inf");
	rz_float_free(tmp);

	tmp = rz_float_new_from_f32(F32_NINF);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "-inf", "float32 -inf");
	rz_float_free(tmp);

	tmp = rz_float_new_from_f64(F64_NINF);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "-inf", "float64 -inf");
	rz_float_free(tmp);

	tmp = rz_float_new_from_f80(F128_NINF);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "-inf", "float80 -inf");
	rz_float_free(tmp);

	tmp = rz_float_new_from_f128(F128_NINF);
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "-inf", "float128 -inf");
	rz_float_free(tmp);

	tmp = rz_float_new_from_f32(1.0795446E-38f);
	mu_assert_streq_free(rz_float_as_hex_string(tmp, true), "0x00758d50", "float32 denormalized hex");
	mu_assert_streq_free(rz_float_as_string(tmp), "+00000000|11101011000110101010000", "float32 denormalized bits");
	mu_assert_streq_free(rz_float_as_dec_string(tmp), "1.07954e-38", "float32 denormalized decimal");
	rz_float_free(tmp);

	mu_end;
}

bool f32_ieee_format_extra_test(void) {
	// normal float
	RzFloat *a = rz_float_new_from_f32(12.24f);
	RzFloat *b = rz_float_new_from_f32(0.02f);
	RzFloat *c = rz_float_new_from_f32(7.890332E9f);
	ut32 exp_a = rz_float_get_exponent_val(a);
	ut32 exp_b = rz_float_get_exponent_val(b);
	ut32 exp_c = rz_float_get_exponent_val(c);

	mu_assert_eq(exp_a, 130, "test float exponent value: normal");
	mu_assert_eq(exp_b, 121, "test float exponent value: small");
	mu_assert_eq(exp_c, 159, "test float exponent value: huge");

	st32 nexp_a = rz_float_get_exponent_val_no_bias(a);
	st32 nexp_b = rz_float_get_exponent_val_no_bias(b);
	st32 nexp_c = rz_float_get_exponent_val_no_bias(c);

	mu_assert_eq(nexp_a, 3, "test float exponent value no bias: normal");
	mu_assert_eq(nexp_b, -6, "test float exponent value no bias: small");
	mu_assert_eq(nexp_c, 32, "test float exponent value no bias: huge");

	// sub-normal -> -126
	RzFloat *s = rz_float_new_from_f32(9.892046E-39f);
	ut32 exp_s = rz_float_get_exponent_val(s);
	st32 nexp_s = rz_float_get_exponent_val_no_bias(s);
	mu_assert_eq(exp_s, 0, "test float exponent value: sub normal");
	mu_assert_eq(nexp_s, -126, "test float exponent value no bias: sub normal");

	// get sign and set sign to float
	rz_float_set_sign(a, true);
	mu_assert_true(rz_float_is_negative(a), "test float set sign");
	mu_assert_true(rz_float_get_sign(a) == true, "test float get sign");

	rz_float_free(a);
	rz_float_free(b);
	rz_float_free(c);
	rz_float_free(s);
	mu_end;
}

bool f32_ieee_cmp_test(void) {
	RzFloat *a = rz_float_new_from_f32(1.12f);
	RzFloat *b = rz_float_new_from_f32(1.11f);
	RzFloat *c = rz_float_new_from_f32(-0.07f);
	RzFloat *d = rz_float_new_from_f32(-1111.1f);
	RzFloat *e = rz_float_new_from_ut32_as_f32(0x3F8F5C29); // 1.12f

	mu_assert_true(rz_float_cmp(a, b) > 0, "test float cmp transitivity 1");
	mu_assert_true(rz_float_cmp(b, c) > 0, "test float cmp transitivity 2");
	mu_assert_true(rz_float_cmp(a, c) > 0, "test float cmp transitivity 3");

	mu_assert_true(rz_float_cmp(b, a) < 0, "test float cmp reverse");

	mu_assert_true(rz_float_cmp(c, d) > 0, "test float cmp in negative");

	mu_assert_true(rz_float_cmp(a, e) == 0, "test float cmp equality");

	RzFloat *pinf = rz_float_new_inf(RZ_FLOAT_IEEE754_BIN_32, false);
	RzFloat *ninf = rz_float_new_inf(RZ_FLOAT_IEEE754_BIN_32, true);
	mu_assert_true(rz_float_cmp(pinf, a) > 0, "test positive inf");
	mu_assert_true(rz_float_cmp(ninf, b) < 0, "test negative inf");

	RzFloat *pzero = rz_float_new_zero(RZ_FLOAT_IEEE754_BIN_32, false);
	RzFloat *nzero = rz_float_new_zero(RZ_FLOAT_IEEE754_BIN_32, true);
	mu_assert_true(rz_float_cmp(pzero, nzero) == 0, "test positive and negative zero equality");
	mu_assert_true(rz_float_cmp(nzero, pzero) == 0, "test negative and positive zero equality");

	rz_float_free(a);
	rz_float_free(b);
	rz_float_free(c);
	rz_float_free(d);
	rz_float_free(e);
	rz_float_free(pinf);
	rz_float_free(ninf);
	rz_float_free(pzero);
	rz_float_free(nzero);

	mu_end;
}

bool f32_ieee_generating_op_test(void) {
	RzFloat *pi = rz_float_new_from_f32(3.1415925f);
	RzFloat *pi_next = rz_float_succ(pi);
	RzFloat *pi_pred = rz_float_pred(pi);
	RzFloat *pi_neg = rz_float_neg(pi);

	mu_assert_streq_free(rz_float_as_hex_string(pi, true), "0x40490fda", "test pi");
	mu_assert_streq_free(rz_float_as_hex_string(pi_next, true), "0x40490fdb", "test next float number of pi");
	mu_assert_streq_free(rz_float_as_hex_string(pi_pred, true), "0x40490fd9", "test previous float number of pi");
	mu_assert_streq_free(rz_float_as_hex_string(pi_neg, true), "0xc0490fda", "test neg pi");

	rz_float_free(pi);
	rz_float_free(pi_next);
	rz_float_free(pi_pred);
	rz_float_free(pi_neg);

	RzFloat *ne = rz_float_new_from_f32(-2.7182817f);
	RzFloat *ne_next = rz_float_succ(ne);
	RzFloat *ne_pred = rz_float_pred(ne);
	RzFloat *ne_neg = rz_float_neg(ne);

	mu_assert_streq_free(rz_float_as_hex_string(ne, true), "0xc02df854", "test euler");
	mu_assert_streq_free(rz_float_as_hex_string(ne_next, true), "0xc02df853", "test euler");
	mu_assert_streq_free(rz_float_as_hex_string(ne_pred, true), "0xc02df855", "test euler");
	mu_assert_streq_free(rz_float_as_hex_string(ne_neg, true), "0x402df854", "test euler");

	rz_float_free(ne);
	rz_float_free(ne_next);
	rz_float_free(ne_pred);
	rz_float_free(ne_neg);

	// boundary test 0x43FFFFFF and 0x48000000
	// fpred(x) < x < fsucc(x)
	RzFloat *carry_case = rz_float_new_from_f32(511.99997f);
	RzFloat *borrow_case = rz_float_new_from_f32(131072.0f);
	RzFloat *succ = rz_float_succ(carry_case);
	RzFloat *pred = rz_float_pred(borrow_case);

	mu_assert_streq_free(rz_float_as_hex_string(succ, true), "0x44000000", "test carry case");
	mu_assert_streq_free(rz_float_as_hex_string(pred, true), "0x47ffffff", "test borrow case");

	RzFloat *neg_carry_case = rz_float_neg(carry_case);
	RzFloat *neg_borrow_case = rz_float_neg(borrow_case);
	RzFloat *neg_pred = rz_float_pred(neg_carry_case);
	RzFloat *neg_succ = rz_float_succ(neg_borrow_case);

	mu_assert_streq_free(rz_float_as_hex_string(neg_pred, true), "0xc4000000", "test pred of neg carry");
	mu_assert_streq_free(rz_float_as_hex_string(neg_succ, true), "0xc7ffffff", "test succ of neg borrow");

	rz_float_free(carry_case);
	rz_float_free(borrow_case);
	rz_float_free(succ);
	rz_float_free(pred);
	rz_float_free(neg_carry_case);
	rz_float_free(neg_borrow_case);
	rz_float_free(neg_pred);
	rz_float_free(neg_succ);

	mu_end;
}

bool f32_new_round_test(void) {
	// test round_significant
	// 1. round 12-bit to 8-bit precision: 1 MMMM MMMM MMMM -> 1 PPPP PPPP
	// round 0001 0101 0011 1000 to 8-bit precision
	// XXXX 1PPP PPPP PGRS (shift to align, P: precision bit, G: guard, R: round, S: sticky
	// 0000 1010 1001 1100
	unsigned char buffer[8] = { 0x15, 0x38 };
	RzBitVector *sig;
	RzBitVector *round_sig;
	bool should_inc = false;

	sig = rz_bv_new_from_bytes_be(buffer, 0, 16);
	mu_assert_streq_free(rz_bv_as_string(sig), "0001010100111000", "test sig from bytes");

	// rne, ties case, round to even
	// 0001 0101 0011 1000 -> 0001 0101 0011, should_inc
	round_sig = rz_float_round_significant(false, sig, 8, RZ_FLOAT_RMODE_RNE, &should_inc);
	mu_assert_true(should_inc, "test rne should not increase case");
	mu_assert_streq_free(rz_bv_as_string(round_sig), "000101010011", "test round sig to 12-bit, rne");
	rz_bv_free(round_sig);

	// rna, ties case, round up when ties
	round_sig = rz_float_round_significant(false, sig, 8, RZ_FLOAT_RMODE_RNA, &should_inc);
	mu_assert_true(should_inc, "test rna, always round up (increase abs) when ties");
	mu_assert_streq_free(rz_bv_as_string(round_sig), "000101010011", "test round sig to 12-bit, rna");
	rz_bv_free(round_sig);

	// rtz
	round_sig = rz_float_round_significant(false, sig, 8, RZ_FLOAT_RMODE_RTZ, &should_inc);
	mu_assert_false(should_inc, "test rtz, always drop, no need to increase");
	mu_assert_streq_free(rz_bv_as_string(round_sig), "000101010011", "test round sig to 12-bit, rtz");
	rz_bv_free(round_sig);

	// rtp
	round_sig = rz_float_round_significant(false, sig, 8, RZ_FLOAT_RMODE_RTP, &should_inc);
	mu_assert_true(should_inc, "test rtp, always inc if positive");
	mu_assert_streq_free(rz_bv_as_string(round_sig), "000101010011", "test round sig to 12-bit, rtp");
	rz_bv_free(round_sig);

	// rtn
	round_sig = rz_float_round_significant(false, sig, 8, RZ_FLOAT_RMODE_RTN, &should_inc);
	mu_assert_false(should_inc, "test rtn, always drop if negative");
	mu_assert_streq_free(rz_bv_as_string(round_sig), "000101010011", "test round sig to 12-bit, rtn");
	rz_bv_free(round_sig);

	// neg case, ties, rne, should not increase abs value
	round_sig = rz_float_round_significant(true, sig, 8, RZ_FLOAT_RMODE_RNE, &should_inc);
	mu_assert_true(should_inc, "test rne in negative");
	rz_bv_free(round_sig);

	// neg case, ties, rna, should increase
	round_sig = rz_float_round_significant(true, sig, 8, RZ_FLOAT_RMODE_RNA, &should_inc);
	mu_assert_true(should_inc, "test rna in negative");
	rz_bv_free(round_sig);

	// neg case, rtz, should not increase
	round_sig = rz_float_round_significant(true, sig, 8, RZ_FLOAT_RMODE_RTZ, &should_inc);
	mu_assert_false(should_inc, "test rtz in negative");
	rz_bv_free(round_sig);

	// neg case, rtp, should not increase since it's negative
	round_sig = rz_float_round_significant(true, sig, 8, RZ_FLOAT_RMODE_RTP, &should_inc);
	mu_assert_false(should_inc, "test rtp in negative");
	rz_bv_free(round_sig);

	// neg case, rtn, should increase
	round_sig = rz_float_round_significant(true, sig, 8, RZ_FLOAT_RMODE_RTN, &should_inc);
	mu_assert_true(should_inc, "test rtn in negative");
	rz_bv_free(round_sig);

	// basic test end
	rz_bv_free(sig);

	// test rne, when it's odd, should increse
	// 0001 0101 0010 1000
	buffer[1] = 0x28;
	sig = rz_bv_new_from_bytes_be(buffer, 0, 16);
	mu_assert_streq_free(rz_bv_as_string(sig), "0001010100101000", "test sig from bytes be, odd significant");

	// rne, inc
	round_sig = rz_float_round_significant(false, sig, 8, RZ_FLOAT_RMODE_RNE, &should_inc);
	mu_assert_false(should_inc, "test rne, already even");
	mu_assert_streq_free(rz_bv_as_string(round_sig), "000101010010", "test rne when significant is odd");
	rz_bv_free(round_sig);

	// rna, should inc
	round_sig = rz_float_round_significant(false, sig, 8, RZ_FLOAT_RMODE_RNA, &should_inc);
	mu_assert_true(should_inc, "test rna, always should round up");
	rz_bv_free(round_sig);

	// 2. test round to 0-bit precision (1.MMM... -> round to integer)
	// rne, 0001 0101 0010 1000 -> 0001 011(GRS) -> 0001, should not inc
	round_sig = rz_float_round_significant(false, sig, 0, RZ_FLOAT_RMODE_RNE, &should_inc);
	mu_assert_false(should_inc, "test round to 0-bit, rne");
	rz_bv_free(round_sig);

	// rna, not ties, round down, not increase
	round_sig = rz_float_round_significant(false, sig, 0, RZ_FLOAT_RMODE_RNA, &should_inc);
	mu_assert_false(should_inc, "test round to 0-bit, rna");
	rz_bv_free(round_sig);

	// rtz, not increase
	round_sig = rz_float_round_significant(false, sig, 0, RZ_FLOAT_RMODE_RTZ, &should_inc);
	mu_assert_false(should_inc, "test round to 0-bit, rtz");
	rz_bv_free(round_sig);

	// rtp, increase
	round_sig = rz_float_round_significant(false, sig, 0, RZ_FLOAT_RMODE_RTP, &should_inc);
	mu_assert_true(should_inc, "test round to 0-bit, rtp");
	rz_bv_free(round_sig);

	// rtn, not increase
	round_sig = rz_float_round_significant(false, sig, 0, RZ_FLOAT_RMODE_RTN, &should_inc);
	mu_assert_false(should_inc, "test round to 0-bit, rtn");
	rz_bv_free(round_sig);

	// 3. test precision > mantissa length
	// round 0001 0101 0010 1000 (12-bit precision) to 23-bit precision
	// 0001 0101 0010 1000 0000 0000 000
	round_sig = rz_float_round_significant(false, sig, 23, RZ_FLOAT_RMODE_RNE, &should_inc);
	mu_assert_false(should_inc, "test round to higher precision, no need to increase");
	mu_assert_streq_free(rz_bv_as_string(round_sig), "000101010010100000000000000", "test round to higher prec");
	rz_bv_free(round_sig);
	rz_bv_free(sig);

	// 4. test round_bv_and_pack
	RzFloat *expected_fval, *round_fval;
	// 0101 1100 0000 0000 0000 0000 1100 -> 26-bit precision round to 23-bit precision
	buffer[0] = 0x5C;
	buffer[1] = 0x00;
	buffer[2] = 0x00;
	buffer[3] = 0xC0;
	sig = rz_bv_new_from_bytes_be(buffer, 0, 28);
	mu_assert_streq_free(rz_bv_as_string(sig), "0101110000000000000000001100", "test pack float : init significant as expected");

	// rne, rna and rtp, round up
	// note that cmp == 0 is equal
	expected_fval = rz_float_new_from_f32(11.500002f);
	round_fval = rz_float_round_bv_and_pack(
		false,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test round and pack to 11.500002, rne");
	rz_float_free(round_fval);

	round_fval = rz_float_round_bv_and_pack(
		false,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RNA);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test round and pack to 11.500002, rna");
	rz_float_free(round_fval);

	round_fval = rz_float_round_bv_and_pack(
		false,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RTP);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test round and pack to 11.500002, rtp");
	rz_float_free(round_fval);
	rz_float_free(expected_fval);

	// rne, rtz and rtn
	expected_fval = rz_float_new_from_f32(11.500001f);
	round_fval = rz_float_round_bv_and_pack(
		false,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RTZ);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test round and pack to 11.500001, rtz");
	rz_float_free(round_fval);

	round_fval = rz_float_round_bv_and_pack(
		false,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RTN);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test round and pack to 11.500001, rtn");
	rz_float_free(round_fval);
	rz_float_free(expected_fval);

	// 5. test round and pack, in negative
	// rne, rna, rtn
	expected_fval = rz_float_new_from_f32(-11.500002f);
	round_fval = rz_float_round_bv_and_pack(
		true,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test negative round and pack to -11.500002, rne");
	rz_float_free(round_fval);

	round_fval = rz_float_round_bv_and_pack(
		true,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RNA);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test negative round and pack to -11.500002, rna");
	rz_float_free(round_fval);

	round_fval = rz_float_round_bv_and_pack(
		true,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RTN);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test negative round and pack to -11.500002, rtn");
	rz_float_free(round_fval);
	rz_float_free(expected_fval);

	// rtp, rtz
	expected_fval = rz_float_new_from_f32(-11.500001f);
	round_fval = rz_float_round_bv_and_pack(
		true,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RTP);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test negative round and pack to -11.500002, rtp");
	rz_float_free(round_fval);

	round_fval = rz_float_round_bv_and_pack(
		true,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RTZ);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test negative round and pack to -11.500002, rtz");
	rz_float_free(round_fval);
	rz_float_free(expected_fval);
	rz_bv_free(sig);

	// 6. another test to rne and rna
	// 0101 1100 0000 0000 0000 0000 0100 -> 28-bit vector round to 23-bit precision
	// already even case
	buffer[3] = 0x40;
	sig = rz_bv_new_from_bytes_be(buffer, 0, 28);
	mu_assert_streq_free(rz_bv_as_string(sig), "0101110000000000000000000100", "test another rne : init significant as expected");

	expected_fval = rz_float_new_from_f32(11.5f);
	round_fval = rz_float_round_bv_and_pack(
		false,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test another rne 1");
	rz_float_free(round_fval);
	rz_float_free(expected_fval);

	expected_fval = rz_float_new_from_f32(11.500001f);
	round_fval = rz_float_round_bv_and_pack(
		false,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RNA);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test another rna 1");
	rz_float_free(round_fval);
	rz_float_free(expected_fval);
	rz_bv_free(sig);

	// 7. test significant carry to exponent case
	// 1111 1111 1111 1111 1111 1111 100(GRS) = 15.999999f, exp = 3
	buffer[0] = 0xFF;
	buffer[1] = 0xFF;
	buffer[2] = 0xFF;
	buffer[3] = 0x80;
	sig = rz_bv_new_from_bytes_be(buffer, 0, 27);
	mu_assert_streq_free(rz_bv_as_string(sig), "111111111111111111111111100", "test sig carry : init significant as expected");
	expected_fval = rz_float_new_from_f32(16.0f);
	round_fval = rz_float_round_bv_and_pack(
		false,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test round sig carry, rne");
	rz_float_free(round_fval);
	rz_float_free(expected_fval);

	expected_fval = rz_float_new_from_f32(15.999999f);
	round_fval = rz_float_round_bv_and_pack(
		false,
		3 + 127,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RTZ);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test round sig carry, rtz");
	rz_float_free(round_fval);
	rz_float_free(expected_fval);
	rz_bv_free(sig);

	// 8. test sub-normal case
	// 0101 1100 0000 0000 0000 0000 1100 -> 26-bit precision round to 23-bit precision
	buffer[0] = 0x5C;
	buffer[1] = 0x00;
	buffer[2] = 0x00;
	buffer[3] = 0xC0;
	sig = rz_bv_new_from_bytes_be(buffer, 0, 27);
	expected_fval = rz_float_new_from_f32(5.14279E-39f);
	round_fval = rz_float_round_bv_and_pack(
		false,
		0,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test round to sub-normal, rne");
	rz_float_free(round_fval);
	rz_float_free(expected_fval);
	rz_bv_free(sig);

	// test sub-normal carry, 1.1754942E-38 round to 1.1754944E-38
	buffer[0] = 0xFF;
	buffer[1] = 0xFF;
	buffer[2] = 0xFF;
	buffer[3] = 0x80;
	sig = rz_bv_new_from_bytes_be(buffer, 0, 27);
	expected_fval = rz_float_new_from_f32(1.1754944E-38f);
	round_fval = rz_float_round_bv_and_pack(
		false,
		0,
		sig,
		RZ_FLOAT_IEEE754_BIN_32,
		RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expected_fval, round_fval), "test round to sub-normal carry case, rne");
	rz_float_free(round_fval);
	rz_float_free(expected_fval);
	rz_bv_free(sig);

	mu_end;
}

bool f32_ieee_fround_test(void) {
	// test round to interal
	RzFloat *expect, *round, *val;
	val = rz_float_new_from_f32(1.1111f);
	expect = rz_float_new_from_f32(1.0f);
	round = rz_float_round_to_integral(val, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, round), "test round to integral 1.0f");
	rz_float_free(val);
	rz_float_free(expect);
	rz_float_free(round);

	val = rz_float_new_from_f32(42.131432f);
	expect = rz_float_new_from_f32(42.0f);
	round = rz_float_round_to_integral(val, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, round), "test round to integral 42.0f");
	rz_float_free(val);
	rz_float_free(expect);
	rz_float_free(round);

	val = rz_float_new_from_f32(1.2345679E8f);
	expect = rz_float_new_from_f32(1.2345679E8f);
	round = rz_float_round_to_integral(val, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, round), "test round to integral 1.2345679E8f");
	rz_float_free(val);
	rz_float_free(expect);
	rz_float_free(round);

	val = rz_float_new_from_f32(0.23751f);
	expect = rz_float_new_from_f32(0.0f);
	round = rz_float_round_to_integral(val, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, round), "test round to integral 0.23751f, rne");
	rz_float_free(expect);
	rz_float_free(round);

	expect = rz_float_new_from_f32(1.0f);
	round = rz_float_round_to_integral(val, RZ_FLOAT_RMODE_RTP);
	mu_assert_false(rz_float_cmp(expect, round), "test round to integral 0.23751f, rtp");
	rz_float_free(val);
	rz_float_free(expect);
	rz_float_free(round);

	val = rz_float_new_from_f32(-5.11234f);
	expect = rz_float_new_from_f32(-5.0f);
	round = rz_float_round_to_integral(val, RZ_FLOAT_RMODE_RTP);
	mu_assert_false(rz_float_cmp(expect, round), "test round to integral -5.11234f");
	rz_float_free(val);
	rz_float_free(expect);
	rz_float_free(round);

	mu_end;
}

bool f32_ieee_cast_test(void) {
	// cast and convert
	RzFloat *expect, *cast_val;
	RzBitVector *val;

	// 1. cast to float
	// 1-1. simple
	val = rz_bv_new_one(10);
	expect = rz_float_new_from_f32(1.0f);
	cast_val = rz_float_cast_float(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, cast_val), "test (cast-float 1)");
	rz_float_free(cast_val);

	cast_val = rz_float_cast_sfloat(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, cast_val), "test (cast-sfloat 1)");
	rz_float_free(cast_val);
	rz_float_free(expect);
	rz_bv_free(val);

	// 1-1b. zero
	val = rz_bv_new_zero(32);
	expect = rz_float_new_zero(RZ_FLOAT_IEEE754_BIN_32, false);
	cast_val = rz_float_cast_float(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, cast_val), "test (cast-float 0)");
	rz_float_free(cast_val);

	cast_val = rz_float_cast_sfloat(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, cast_val), "test (cast-sfloat 0)");
	rz_float_free(cast_val);
	rz_float_free(expect);
	rz_bv_free(val);

	// 1-2. normal
	val = rz_bv_new_from_ut64(32, 12345678);
	expect = rz_float_new_from_f32(12345678.0f);
	cast_val = rz_float_cast_float(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, cast_val), "test (cast-float 12345678)");
	rz_float_free(cast_val);

	cast_val = rz_float_cast_sfloat(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, cast_val), "test (cast-sfloat 12345678)");
	rz_float_free(cast_val);
	rz_float_free(expect);
	rz_bv_free(val);

	// 1-3. big num, inexact
	val = rz_bv_new_from_ut64(32, 123456789);
	expect = rz_float_new_from_f32(1.2345679E8f);
	cast_val = rz_float_cast_float(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, cast_val), "test (cast-float 123456789)");
	rz_float_free(cast_val);

	cast_val = rz_float_cast_sfloat(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, cast_val), "test (cast-sfloat 123456789)");
	rz_float_free(cast_val);
	rz_float_free(expect);
	rz_bv_free(val);

	// Preserve a lone bit shifted into the sticky position.
	val = rz_bv_new_from_ut64(32, 134217730);
	cast_val = rz_float_cast_float(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_streq_free(rz_float_as_hex_string(cast_val, true), "0x4d000000", "sticky bit rounds integer conversion down with rne");
	mu_assert_true(cast_val->exception & RZ_FLOAT_E_INEXACT, "sticky bit marks integer conversion inexact");
	rz_float_free(cast_val);
	cast_val = rz_float_cast_float(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RTP);
	mu_assert_streq_free(rz_float_as_hex_string(cast_val, true), "0x4d000001", "sticky bit rounds integer conversion up with rtp");
	mu_assert_true(cast_val->exception & RZ_FLOAT_E_INEXACT, "directed integer conversion remains inexact");
	rz_float_free(cast_val);
	rz_bv_free(val);

	// Integer overflow follows the requested rounding direction and is inexact.
	val = rz_bv_new(129);
	rz_bv_set(val, 128, true);
	cast_val = rz_float_cast_float(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_streq_free(rz_float_as_hex_string(cast_val, true), "0x7f800000", "nearest integer overflow produces infinity");
	mu_assert_true(cast_val->exception & RZ_FLOAT_E_OVERFLOW, "integer overflow raises overflow");
	mu_assert_true(cast_val->exception & RZ_FLOAT_E_INEXACT, "integer overflow raises inexact");
	rz_float_free(cast_val);
	cast_val = rz_float_cast_float(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RTZ);
	mu_assert_streq_free(rz_float_as_hex_string(cast_val, true), "0x7f7fffff", "round-zero integer overflow produces the largest finite value");
	mu_assert_true(cast_val->exception & RZ_FLOAT_E_OVERFLOW, "directed integer overflow raises overflow");
	mu_assert_true(cast_val->exception & RZ_FLOAT_E_INEXACT, "directed integer overflow raises inexact");
	rz_float_free(cast_val);
	rz_bv_free(val);

	// 1-4. cast-float negative
	// 1111 1111 1111 1111 -> unsigned : 2^16 - 1 = 65535, signed : -1
	val = rz_bv_new_from_st64(16, -1);
	expect = rz_float_new_from_f32(-1.0f);
	cast_val = rz_float_cast_sfloat(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, cast_val), "test (cast-sfloat -1)");
	rz_float_free(cast_val);
	rz_float_free(expect);

	expect = rz_float_new_from_f32(65535.0f);
	cast_val = rz_float_cast_float(val, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect, cast_val), "test (cast-float -1)");
	rz_float_free(cast_val);
	rz_float_free(expect);
	rz_bv_free(val);

	// 2. test cast to integer
	// 2-1. simple
	RzFloat *fval;
	RzBitVector *expect_bv, *cast_bv;

	// test cast_sint only, since cast_int is a wrapper of cast_sint
	fval = rz_float_new_from_f32(1.0f);
	expect_bv = rz_bv_new_one(32);
	cast_bv = rz_float_cast_sint(fval, 32, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_bv_eq(expect_bv, cast_bv), "test (cast-sint 1.0f)");
	rz_float_free(fval);
	rz_bv_free(cast_bv);
	rz_bv_free(expect_bv);

	// 2-2. normal
	fval = rz_float_new_from_f32(12345678.0f);
	expect_bv = rz_bv_new_from_ut64(32, 12345678);
	cast_bv = rz_float_cast_sint(fval, 32, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_bv_eq(expect_bv, cast_bv), "test (cast-sint 12345678.0f)");
	rz_float_free(fval);
	rz_bv_free(cast_bv);
	rz_bv_free(expect_bv);

	fval = rz_float_new_from_f32(1.125f);
	expect_bv = rz_bv_new_from_ut64(32, 2);
	cast_bv = rz_float_cast_sint(fval, 32, RZ_FLOAT_RMODE_RTP);
	mu_assert_true(rz_bv_eq(expect_bv, cast_bv), "sticky bit rounds 1.125f toward positive infinity");
	rz_float_free(fval);
	rz_bv_free(cast_bv);
	rz_bv_free(expect_bv);

	// 2-3. huge
	fval = rz_float_new_from_f32(1.2345679E8f);
	expect_bv = rz_bv_new_from_ut64(32, 123456792);
	cast_bv = rz_float_cast_sint(fval, 32, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_bv_eq(expect_bv, cast_bv), "test (cast-sint 1.2345679E8)");
	rz_float_free(fval);
	rz_bv_free(cast_bv);
	rz_bv_free(expect_bv);

	// 2-4. negative
	fval = rz_float_new_from_f32(-1.0f);
	expect_bv = rz_bv_new_from_ut64(32, 0xFFFFFFFF);
	cast_bv = rz_float_cast_sint(fval, 32, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_bv_eq(expect_bv, cast_bv), "test (cast-sint -1.0f)");
	rz_float_free(fval);
	rz_bv_free(cast_bv);
	rz_bv_free(expect_bv);

	// 2-5 normal negative
	fval = rz_float_new_from_f32(-1234.0f);
	expect_bv = rz_bv_new_from_ut64(64, 0xFFFFFFFFFFFFFB2E);
	cast_bv = rz_float_cast_sint(fval, 64, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_bv_eq(expect_bv, cast_bv), "test (cast-sint -1234.0f)");
	rz_float_free(fval);
	rz_bv_free(cast_bv);
	rz_bv_free(expect_bv);

	// 2-6 pure small number
	fval = rz_float_new_from_f32(0.119823f);
	expect_bv = rz_bv_new_zero(16);
	cast_bv = rz_float_cast_sint(fval, 16, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_bv_eq(expect_bv, cast_bv), "test (cast-sint 0.119823f), rne");
	rz_float_free(fval);
	rz_bv_free(cast_bv);
	rz_bv_free(expect_bv);

	fval = rz_float_new_from_f32(0.119823f);
	expect_bv = rz_bv_new_one(16);
	cast_bv = rz_float_cast_sint(fval, 16, RZ_FLOAT_RMODE_RTP);
	mu_assert_true(rz_bv_eq(expect_bv, cast_bv), "test (cast-sint 0.119823f), rtp");
	rz_float_free(fval);
	rz_bv_free(cast_bv);
	rz_bv_free(expect_bv);

	// round to -1 in 2's complement
	fval = rz_float_new_from_f32(-0.119823f);
	expect_bv = rz_bv_new_from_st64(16, -1);
	cast_bv = rz_float_cast_sint(fval, 16, RZ_FLOAT_RMODE_RTN);
	mu_assert_true(rz_bv_eq(expect_bv, cast_bv), "test (cast-sint -0.119823f)");
	mu_assert_eq(rz_bv_to_ut64(cast_bv), UT16_MAX, "test (cast-sint -0.119823f) value");
	rz_float_free(fval);
	rz_bv_free(cast_bv);
	rz_bv_free(expect_bv);

	// Cast (negative) zero
	fval = rz_float_new_zero(RZ_FLOAT_IEEE754_BIN_32, true);
	expect_bv = rz_bv_new_zero(16);
	cast_bv = rz_float_cast_sint(fval, 16, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_bv_eq(expect_bv, cast_bv), "test (cast-sint -0.0f), rne");
	rz_float_free(fval);
	rz_bv_free(cast_bv);
	rz_bv_free(expect_bv);

	// Cast zero
	fval = rz_float_new_zero(RZ_FLOAT_IEEE754_BIN_32, false);
	expect_bv = rz_bv_new_zero(16);
	cast_bv = rz_float_cast_sint(fval, 16, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_bv_eq(expect_bv, cast_bv), "test (cast-sint -0.0f), rne");
	rz_float_free(fval);
	rz_bv_free(cast_bv);
	rz_bv_free(expect_bv);

	// 3. convert
	RzFloat *old_f = rz_float_new_from_f32(42.0f);
	RzFloat *expect_f = rz_float_new_from_f64(42.0);
	RzFloat *new_cast = rz_float_convert(old_f, RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect_f, new_cast), "test convert 42.0f to 42.0 double");
	rz_float_free(old_f);
	rz_float_free(expect_f);
	rz_float_free(new_cast);

	old_f = rz_float_new_from_f64(42.0);
	expect_f = rz_float_new_from_f32(42.0f);
	new_cast = rz_float_convert(old_f, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect_f, new_cast), "test convert 42.0d to 42.0f ");
	rz_float_free(old_f);
	rz_float_free(expect_f);
	rz_float_free(new_cast);

	old_f = rz_float_new_from_f64(3.1415926535);
	expect_f = rz_float_new_from_f32(3.1415927f);
	new_cast = rz_float_convert(old_f, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect_f, new_cast), "test convert pi from double to float");
	rz_float_free(old_f);
	rz_float_free(expect_f);
	rz_float_free(new_cast);
	mu_end;
}

static RzFloat *new_f80_from_bytes(const char *bytes) {
	RzBitVector *bv = rz_bv_new_from_bytes_be((const unsigned char *)bytes, 0, 80);
	RzFloat *ret = rz_float_new_from_bv(bv);
	rz_bv_free(bv);

	return ret;
}

bool float_convert_range_test(void) {
	/* Exact values in the target subnormal range must survive narrowing. */
	RzFloat *source = rz_float_new_from_f64(0x1p-127);
	RzFloat *converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0x00400000", "exact binary32 subnormal conversion");
	mu_assert_eq(converted->exception, 0, "exact subnormal conversion has no IEEE exception");
	rz_float_free(converted);
	rz_float_free(source);

	/* A half-ULP below the minimum subnormal exercises gradual underflow and
	 * the sign-dependent directed rounding modes. */
	source = rz_float_new_from_f64(0x1p-150);
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0x00000000", "ties-to-even rounds half a minimum subnormal to zero");
	mu_assert_true(converted->exception & RZ_FLOAT_E_UNDERFLOW, "tiny inexact conversion raises underflow");
	mu_assert_true(converted->exception & RZ_FLOAT_E_INEXACT, "tiny inexact conversion raises inexact");
	rz_float_free(converted);
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RTP);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0x00000001", "round-positive produces the minimum positive subnormal");
	rz_float_free(converted);
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RTZ);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0x00000000", "round-zero produces positive zero");
	rz_float_free(converted);
	rz_float_free(source);

	source = rz_float_new_from_f64(-0x1p-150);
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RTN);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0x80000001", "round-negative produces the minimum negative subnormal");
	rz_float_free(converted);
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RTP);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0x80000000", "round-positive produces negative zero");
	rz_float_free(converted);
	rz_float_free(source);

	/* Narrowing must round once at the target precision. */
	source = rz_float_new_from_f64(1.0 + 0x1p-24);
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0x3f800000", "ties-to-even rounds to 1.0f");
	mu_assert_true(converted->exception & RZ_FLOAT_E_INEXACT, "precision loss raises inexact");
	rz_float_free(converted);
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RTP);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0x3f800001", "round-positive selects the next binary32 value");
	rz_float_free(converted);
	rz_float_free(source);

	/* Overflow chooses infinity or the largest finite value according to the
	 * rounding direction, while always reporting overflow and inexact. */
	source = rz_float_new_from_f64(0x1p128);
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0x7f800000", "nearest overflow produces positive infinity");
	mu_assert_true(converted->exception & RZ_FLOAT_E_OVERFLOW, "overflow conversion raises overflow");
	mu_assert_true(converted->exception & RZ_FLOAT_E_INEXACT, "overflow conversion raises inexact");
	rz_float_free(converted);
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RTZ);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0x7f7fffff", "round-zero overflow produces the largest finite value");
	rz_float_free(converted);
	rz_float_free(source);

	source = rz_float_new_from_f64(-0x1p128);
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RTN);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0xff800000", "round-negative overflow produces negative infinity");
	rz_float_free(converted);
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RTP);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0xff7fffff", "round-positive overflow produces the largest finite negative value");
	rz_float_free(converted);
	rz_float_free(source);

	/* Exercise the binary80 source path used by the M68K lifter. */
	source = new_f80_from_bytes("\x3f\x80\x80\x00\x00\x00\x00\x00\x00\x00");
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0x00400000", "binary80 narrows to an exact binary32 subnormal");
	mu_assert_eq(converted->exception, 0, "exact binary80 subnormal conversion has no IEEE exception");
	rz_float_free(converted);
	rz_float_free(source);

	/* Existing exception metadata is cumulative across conversions. */
	source = rz_float_new_from_f64(1.0);
	source->exception = RZ_FLOAT_E_DIV_ZERO;
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(converted->exception & RZ_FLOAT_E_DIV_ZERO, "conversion preserves source exception metadata");
	rz_float_free(converted);
	rz_float_free(source);

	/* Keep the binary16 dispatch covered as well. */
	source = rz_float_new_from_f32(1.5f);
	converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_16, RZ_FLOAT_RMODE_RNE);
	mu_assert_streq_free(rz_float_as_hex_string(converted, true), "0x3e00", "binary32 converts to binary16");
	rz_float_free(converted);
	rz_float_free(source);

	mu_end;
}

bool float_convert_snan_test(void) {
	/* Converting a signaling NaN quiets it and must raise the
	 * invalid-operation exception, like the SoftFloat conversion paths do. */
	RzFloat *snan32 = rz_float_new_snan(RZ_FLOAT_IEEE754_BIN_32);
	RzFloat *converted = rz_float_convert(snan32, RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_float_is_nan(converted), "sNaN converts to a NaN");
	mu_assert_eq(rz_float_detect_spec(converted), RZ_FLOAT_SPEC_QNAN, "sNaN conversion quiets the NaN");
	mu_assert_true(converted->exception & RZ_FLOAT_E_INVALID_OP, "sNaN conversion raises invalid operation");
	rz_float_free(converted);

	converted = rz_float_convert(snan32, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_eq(rz_float_detect_spec(converted), RZ_FLOAT_SPEC_QNAN, "same-format sNaN conversion quiets the NaN");
	mu_assert_true(converted->exception & RZ_FLOAT_E_INVALID_OP, "same-format sNaN conversion raises invalid operation");
	rz_float_free(converted);
	rz_float_free(snan32);

	/* Quiet NaNs convert without raising invalid operation. */
	RzFloat *qnan32 = rz_float_new_qnan(RZ_FLOAT_IEEE754_BIN_32);
	converted = rz_float_convert(qnan32, RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE);
	mu_assert_eq(rz_float_detect_spec(converted), RZ_FLOAT_SPEC_QNAN, "qNaN converts to a quiet NaN");
	mu_assert_false(converted->exception & RZ_FLOAT_E_INVALID_OP, "qNaN conversion does not raise invalid operation");
	rz_float_free(converted);
	rz_float_free(qnan32);
	mu_end;
}

bool float_convert_nan_payload_test(void) {
	const ut64 inputs[] = {
		0x7ff0000000000042ULL,
		0x7ff8000000000042ULL,
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(inputs); i++) {
		RzFloat *source = rz_float_new_from_ut64_as_f64(inputs[i]);
		mu_assert_notnull(source, "create source NaN");

		RzFloat *converted = rz_float_convert(source,
			RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE);
		mu_assert_notnull(converted, "convert NaN");

		bool invalid = converted->exception & RZ_FLOAT_E_INVALID_OP;
		char *hex = rz_float_as_hex_string(converted, true);

		rz_float_free(converted);
		rz_float_free(source);

		mu_assert_eq(invalid, i == 0, "correct invalid-operation flag");
		mu_assert_streq_free(hex, "0x7ff8000000000042",
			"NaN conversion preserves payload");
	}

	mu_end;
}

bool float_convert_nan_roundtrip_test(void) {
	RzFloat *source = rz_float_new_from_ut32_as_f32(0xffc00042);
	mu_assert_notnull(source, "create source NaN");

	RzFloat *wide = rz_float_convert(source,
		RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE);
	mu_assert_notnull(wide, "widen NaN");

	RzFloat *narrow = rz_float_convert(wide,
		RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_notnull(narrow, "narrow NaN");

	char *wide_hex = rz_float_as_hex_string(wide, true);
	char *hex = rz_float_as_hex_string(narrow, true);
	bool invalid = narrow->exception & RZ_FLOAT_E_INVALID_OP;

	rz_float_free(source);
	rz_float_free(wide);
	rz_float_free(narrow);

	mu_assert_false(invalid, "quiet NaN does not raise invalid operation");
	mu_assert_streq_free(wide_hex, "0xfff8000840000000", "widening keeps sign and payload");
	mu_assert_streq_free(hex, "0xffc00042",
		"NaN roundtrip preserves sign and payload");

	mu_end;
}

bool float_convert_nan_formats_test(void) {
	const struct {
		RzFloatFormat format;
		ut32 quiet_bit;
	} formats[] = {
		{ RZ_FLOAT_IEEE754_BIN_16, 9 },
		{ RZ_FLOAT_IEEE754_BIN_32, 22 },
		{ RZ_FLOAT_IEEE754_BIN_64, 51 },
		{ RZ_FLOAT_IEEE754_BIN_80, 62 },
		{ RZ_FLOAT_IEEE754_BIN_128, 111 },
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(formats); i++) {
		for (size_t j = 0; j < RZ_ARRAY_SIZE(formats); j++) {
			for (int signaling = 0; signaling < 2; signaling++) {
				RzFloat *source = rz_float_new_qnan(formats[i].format);
				mu_assert_notnull(source, "create source NaN");

				rz_bv_set(source->s, 0, false);
				rz_bv_set(source->s, formats[i].quiet_bit - 1, true);
				rz_bv_set(source->s, formats[i].quiet_bit, !signaling);
				rz_float_set_sign(source, true);
				source->exception = RZ_FLOAT_E_INEXACT;

				RzFloat *converted = rz_float_convert(source,
					formats[j].format, RZ_FLOAT_RMODE_RNE);
				mu_assert_notnull(converted, "convert NaN");

				RzFloatSpec spec = rz_float_detect_spec(converted);
				bool sign = rz_float_get_sign(converted);
				bool payload = rz_bv_get(converted->s, formats[j].quiet_bit - 1);
				ut32 exception = converted->exception;

				rz_float_free(source);
				rz_float_free(converted);

				mu_assert_eq(spec, RZ_FLOAT_SPEC_QNAN, "result is a quiet NaN");
				mu_assert_true(sign, "sign is kept");
				mu_assert_true(payload, "most significant payload bit is kept");
				mu_assert_true(exception & RZ_FLOAT_E_INEXACT, "previous exceptions are kept");
				mu_assert_eq(!!(exception & RZ_FLOAT_E_INVALID_OP), signaling, "invalid operation only for sNaN");
			}
		}
	}

	mu_end;
}

bool float_convert_nan_narrow_payload_test(void) {
	/* The payload is only in bits that binary32 cannot hold: the result is the
	 * quiet NaN with a zero payload, and the sNaN still raises invalid operation. */
	RzFloat *source = rz_float_new_from_ut64_as_f64(0x7ff0000000000001ULL);
	mu_assert_notnull(source, "create source sNaN");
	RzFloat *converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_notnull(converted, "narrow sNaN");
	bool invalid = converted->exception & RZ_FLOAT_E_INVALID_OP;
	char *hex = rz_float_as_hex_string(converted, true);
	rz_float_free(source);
	rz_float_free(converted);
	mu_assert_true(invalid, "sNaN raises invalid operation");
	mu_assert_streq_free(hex, "0x7fc00000", "payload bits beyond binary32 are dropped");
	mu_end;
}

bool float_convert_nan_rounding_mode_test(void) {
	/* NaN conversion does not depend on the rounding mode. */
	RzFloat *source = rz_float_new_from_ut32_as_f32(0x7fc00042);
	mu_assert_notnull(source, "create source qNaN");

	RzFloat *converted = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_UNK);
	mu_assert_notnull(converted, "convert NaN with unknown rounding mode");

	bool invalid = converted->exception & RZ_FLOAT_E_INVALID_OP;
	char *hex = rz_float_as_hex_string(converted, true);

	rz_float_free(source);
	rz_float_free(converted);

	mu_assert_false(invalid, "quiet NaN does not raise invalid operation");
	mu_assert_streq_free(hex, "0x7ff8000840000000", "NaN conversion ignores rounding mode");

	mu_end;
}

bool float_convert_noncanonical_nan_test(void) {
	/* Unsupported binary80 encodings must produce the
	 * default NaN and raise invalid operation. */
	const struct {
		ut64 significand;
		const char *f64;
		const char *f80;
	} inputs[] = {
		{ 0x0000000000000000ULL, "0xfff8000000000000", "0xffffc000000000000000" },
		{ 0x4000000000000042ULL, "0xfff8000000000000", "0xffffc000000000000000" },
		{ 0x0000000000000042ULL, "0xfff8000000000000", "0xffffc000000000000000" },
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(inputs); i++) {
		RzFloat *source = rz_float_new(RZ_FLOAT_IEEE754_BIN_80);
		mu_assert_notnull(source, "create binary80 float");

		rz_bv_set_from_ut64(source->s, inputs[i].significand);
		rz_bv_set_range(source->s, 64, 78, true);
		source->exception = RZ_FLOAT_E_INEXACT;

		mu_assert_true(rz_float_is_nan(source), "noncanonical binary80 encoding is classified as NaN");

		RzFloat *f64 = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE);
		RzFloat *f80 = rz_float_convert(source, RZ_FLOAT_IEEE754_BIN_80, RZ_FLOAT_RMODE_RNE);

		mu_assert_notnull(f64, "convert to binary64");
		mu_assert_notnull(f80, "convert to binary80");

		ut32 f64_exception = f64->exception;
		ut32 f80_exception = f80->exception;
		char *f64_hex = rz_float_as_hex_string(f64, true);
		char *f80_hex = rz_float_as_hex_string(f80, true);

		rz_float_free(source);
		rz_float_free(f64);
		rz_float_free(f80);

		mu_assert_true(f64_exception & RZ_FLOAT_E_INVALID_OP, "binary64 raises invalid operation");
		mu_assert_true(f80_exception & RZ_FLOAT_E_INVALID_OP, "binary80 raises invalid operation");

		mu_assert_true(f64_exception & RZ_FLOAT_E_INEXACT, "binary64 preserves previous exceptions");
		mu_assert_true(f80_exception & RZ_FLOAT_E_INEXACT, "binary80 preserves previous exceptions");

		mu_assert_streq_free(f64_hex, inputs[i].f64, "binary64 default NaN");
		mu_assert_streq_free(f80_hex, inputs[i].f80, "binary80 default NaN");
	}
	mu_end;
}

bool f80_ieee_fma_test(void) {
	/* The exact product-sum (1 + 2^-63) * 1 + (2^-64 - 2^-113) rounds to
	 * 1 + 2^-63 in a single rounding. Staging it through an f128 FMA double
	 * rounds (113 bits, then 64) and the staged tie carries twice, yielding
	 * 1 + 2^-62 instead; a round-to-odd intermediate prevents that. */
	RzFloatRPrecision saved_precision = rz_float_ext80_get_rounding_precision();
	rz_float_ext80_set_rounding_precision(RZ_FLOAT_RPREC_80);
	RzFloat *a = new_f80_from_bytes("\x3f\xff\x80\x00\x00\x00\x00\x00\x00\x01");
	RzFloat *b = new_f80_from_bytes("\x3f\xff\x80\x00\x00\x00\x00\x00\x00\x00");
	RzFloat *c = new_f80_from_bytes("\x3f\xbe\xff\xff\xff\xff\xff\xff\x80\x00");
	RzFloat *res = rz_float_fma(a, b, c, RZ_FLOAT_RMODE_RNE);
	mu_assert_streq_free(rz_float_as_hex_string(res, true), "0x3fff8000000000000001",
		"binary80 fma rounds the product-sum once");
	mu_assert_true(res->exception & RZ_FLOAT_E_INEXACT, "binary80 fma of an inexact result raises inexact");
	rz_float_free(res);
	rz_float_free(c);
	rz_float_free(b);
	rz_float_free(a);
	rz_float_ext80_set_rounding_precision(saved_precision);
	mu_end;
}

bool f80_ieee_special_num_test(void) {
	RzFloat *pinf = rz_float_new_inf(RZ_FLOAT_IEEE754_BIN_80, false);
	RzFloat *pseudo_inf = new_f80_from_bytes("\x7f\xff\x00\x00\x00\x00\x00\x00\x00\x00");
	RzFloat *ninf = rz_float_new_inf(RZ_FLOAT_IEEE754_BIN_80, true);
	RzFloat *pseudo_ninf = new_f80_from_bytes("\xff\xff\x00\x00\x00\x00\x00\x00\x00\x00");
	RzFloat *qnan = rz_float_new_qnan(RZ_FLOAT_IEEE754_BIN_80);
	RzFloat *snan = rz_float_new_snan(RZ_FLOAT_IEEE754_BIN_80);
	RzFloat *one = new_f80_from_bytes("\x3f\xff\x80\x00\x00\x00\x00\x00\x00\x00");
	RzFloat *pseudo_denormal = new_f80_from_bytes("\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00");

	mu_assert_streq_free(rz_float_as_hex_string(pinf, true), "0x7fff8000000000000000", "binary80 infinity has an explicit integer bit");
	mu_assert_streq_free(rz_float_as_hex_string(qnan, true), "0x7fffc000000000000001", "binary80 quiet NaN has distinct integer and quiet bits");
	mu_assert_streq_free(rz_float_as_hex_string(snan, true), "0x7fff8000000000000001", "binary80 signaling NaN keeps the quiet bit clear");
	mu_assert_true(rz_float_is_inf(pinf), "detect canonical binary80 infinity");
	mu_assert_true(rz_float_is_nan(pseudo_inf), "detect unsupported binary80 pseudo-infinity as NaN");
	mu_assert_true(rz_float_is_nan(pseudo_ninf), "detect unsupported negative binary80 pseudo-infinity as NaN");
	mu_assert_true(rz_float_cmp(pinf, pseudo_inf) != 0, "canonical and unsupported positive infinity differ");
	mu_assert_true(rz_float_cmp(ninf, pseudo_ninf) != 0, "canonical and unsupported negative infinity differ");
	mu_assert_false(rz_float_is_equal(pinf, pseudo_inf), "canonical and unsupported positive infinity are unequal");
	mu_assert_false(rz_float_is_equal(pseudo_inf, pinf), "unsupported positive infinity equality is symmetric");
	mu_assert_false(rz_float_is_equal(ninf, pseudo_ninf), "canonical and unsupported negative infinity are unequal");
	mu_assert_false(rz_float_is_equal(pseudo_ninf, ninf), "unsupported negative infinity equality is symmetric");
	mu_assert_true(rz_float_detect_spec(qnan) == RZ_FLOAT_SPEC_QNAN, "detect binary80 quiet NaN");
	mu_assert_true(rz_float_detect_spec(snan) == RZ_FLOAT_SPEC_SNAN, "detect binary80 signaling NaN");
	mu_assert_false(rz_float_is_zero(pseudo_denormal), "binary80 pseudo-denormal is nonzero");
	RzFloat *pseudo_qnan = rz_float_dup(qnan);
	rz_bv_set(pseudo_qnan->s, 63, false);
	mu_assert_true(rz_float_is_nan(pseudo_qnan), "detect binary80 NaN with a clear integer bit");
	mu_assert_false(rz_float_is_equal(qnan, pseudo_qnan), "binary80 NaN integer bits are not normalized by equality");

	RzFloat *pred_inf = rz_float_pred(pinf);
	RzFloat *succ_pred_inf = rz_float_succ(pred_inf);
	RzFloat *succ_ninf = rz_float_succ(ninf);
	mu_assert_streq_free(rz_float_as_hex_string(pred_inf, true), "0x7fff7fffffffffffffff", "predecessor follows the binary80 encoding order");
	mu_assert_streq_free(rz_float_as_hex_string(succ_pred_inf, true), "0x7fff8000000000000000", "successor returns canonical binary80 infinity");
	mu_assert_true(rz_float_is_equal(pinf, succ_pred_inf), "successor is canonical infinity");
	mu_assert_true(rz_float_is_equal(succ_pred_inf, pinf), "successor infinity equality is symmetric");
	mu_assert_streq_free(rz_float_as_hex_string(succ_ninf, true), "0xffff7fffffffffffffff", "successor follows the binary80 encoding order");

	RzFloat *inf_product = rz_float_mul(pinf, pinf, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_float_is_inf(inf_product), "binary80 infinity multiplied by infinity stays infinite");
	mu_assert_false(inf_product->exception & RZ_FLOAT_E_INVALID_OP, "infinity multiplied by infinity is valid");

	RzFloat *nan_sum = rz_float_add(qnan, one, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_float_is_nan(nan_sum), "binary80 quiet NaN propagates through arithmetic");
	mu_assert_false(nan_sum->exception & RZ_FLOAT_E_INVALID_OP, "quiet NaN propagation does not raise invalid");

	RzFloat *neg_nan = rz_float_neg(qnan);
	RzFloat *nan32 = rz_float_convert(neg_nan, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	RzFloat *roundtrip_nan = rz_float_convert(nan32, RZ_FLOAT_IEEE754_BIN_80, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_float_get_sign(roundtrip_nan), "NaN conversion preserves its sign");

	rz_float_free(roundtrip_nan);
	rz_float_free(nan32);
	rz_float_free(neg_nan);
	rz_float_free(nan_sum);
	rz_float_free(inf_product);
	rz_float_free(succ_ninf);
	rz_float_free(succ_pred_inf);
	rz_float_free(pred_inf);
	rz_float_free(pseudo_qnan);
	rz_float_free(pseudo_denormal);
	rz_float_free(one);
	rz_float_free(snan);
	rz_float_free(qnan);
	rz_float_free(pseudo_ninf);
	rz_float_free(ninf);
	rz_float_free(pseudo_inf);
	rz_float_free(pinf);
	mu_end;
}

bool f80_ieee_cast_sint_test(void) {
	// binary80 has no hidden bit: the integer part of the significand is stored
	// explicitly, unlike other IEEE-754 formats where it is implicit for normals
	RzFloat *f80_val = new_f80_from_bytes("\x40\x00\xc0\x00\x00\x00\x00\x00\x00\x00");
	RzBitVector *expected_bv = rz_bv_new_from_ut64(32, 3);
	RzBitVector *cast_bv = rz_float_cast_sint(f80_val, 32, RZ_FLOAT_RMODE_RNE);

	mu_assert_true(rz_bv_eq(expected_bv, cast_bv), "cast-sint preserves 3.0 in ieee754-bin80");

	rz_float_free(f80_val);
	rz_bv_free(expected_bv);
	rz_bv_free(cast_bv);

	mu_end;
}

// Casts a float of below one to a 32-bit integer and compares with \p expect.
static bool cast_sint_below_one(RzFloat *f, RzFloatRMode mode, st32 expect) {
	RzBitVector *cast_bv = rz_float_cast_sint(f, 32, mode);
	bool ok = cast_bv && rz_bv_to_ut32(cast_bv) == (ut32)expect;
	rz_bv_free(cast_bv);
	rz_float_free(f);
	return ok;
}

bool float_cast_sint_below_one_test(void) {
	// the fraction keeps its place below the radix point whatever the exponent
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f32(0.75f), RZ_FLOAT_RMODE_RNE, 1), "cast-sint 0.75f, rne");
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f32(0.9117f), RZ_FLOAT_RMODE_RNE, 1), "cast-sint 0.9117f, rne");
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f32(0.5f), RZ_FLOAT_RMODE_RNE, 0), "cast-sint 0.5f, rne");
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f32(0.5f), RZ_FLOAT_RMODE_RNA, 1), "cast-sint 0.5f, rna");
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f32(0.3f), RZ_FLOAT_RMODE_RNE, 0), "cast-sint 0.3f, rne");
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f32(0.00390625f), RZ_FLOAT_RMODE_RTP, 1), "cast-sint 2^-8, rtp");
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f32(-0.75f), RZ_FLOAT_RMODE_RNE, -1), "cast-sint -0.75f, rne");
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f64(0.75), RZ_FLOAT_RMODE_RNE, 1), "cast-sint 0.75, rne");
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f64(-0.6), RZ_FLOAT_RMODE_RNE, -1), "cast-sint -0.6, rne");
	mu_assert_true(cast_sint_below_one(new_f80_from_bytes("\x3f\xfe\xc0\x00\x00\x00\x00\x00\x00\x00"), RZ_FLOAT_RMODE_RNE, 1),
		"cast-sint 0.75 in ieee754-bin80, rne");
	// a negative value whose magnitude rounds to zero is zero
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f32(-0.25f), RZ_FLOAT_RMODE_RNE, 0), "cast-sint -0.25f, rne");
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f32(-0.5f), RZ_FLOAT_RMODE_RNE, 0), "cast-sint -0.5f, rne");
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f32(-0.75f), RZ_FLOAT_RMODE_RTZ, 0), "cast-sint -0.75f, rtz");
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f32(-0.75f), RZ_FLOAT_RMODE_RTP, 0), "cast-sint -0.75f, rtp");
	mu_assert_true(cast_sint_below_one(rz_float_new_from_f32(-0.119823f), RZ_FLOAT_RMODE_RTN, -1), "cast-sint -0.119823f, rtn");
	mu_end;
}

bool f80_ieee_cast_sint_large_test(void) {
	RzFloat *f80_val = new_f80_from_bytes("\x40\x1b\x80\x00\x00\x00\x00\x00\x00\x00");
	RzBitVector *expected_bv = rz_bv_new_from_ut64(32, 1ULL << 28);
	RzBitVector *cast_bv = rz_float_cast_sint(f80_val, 32, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_bv_eq(expected_bv, cast_bv), "cast-sint preserves 2^28 in ieee754-bin80");
	rz_float_free(f80_val);
	rz_bv_free(expected_bv);
	rz_bv_free(cast_bv);

	f80_val = new_f80_from_bytes("\x40\x1c\x80\x00\x00\x00\x00\x00\x00\x00");
	expected_bv = rz_bv_new_from_ut64(32, 1ULL << 29);
	cast_bv = rz_float_cast_sint(f80_val, 32, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_bv_eq(expected_bv, cast_bv), "cast-sint preserves 2^29 in ieee754-bin80");
	rz_float_free(f80_val);
	rz_bv_free(expected_bv);
	rz_bv_free(cast_bv);

	f80_val = new_f80_from_bytes("\x40\x1d\x80\x00\x00\x00\x00\x00\x00\x00");
	expected_bv = rz_bv_new_from_ut64(32, 1ULL << 30);
	cast_bv = rz_float_cast_sint(f80_val, 32, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_bv_eq(expected_bv, cast_bv), "cast-sint preserves 2^30 in ieee754-bin80");
	rz_float_free(f80_val);
	rz_bv_free(expected_bv);
	rz_bv_free(cast_bv);

	f80_val = new_f80_from_bytes("\x40\x1e\x80\x00\x00\x00\x00\x00\x00\x00");
	expected_bv = rz_bv_new_from_ut64(32, 1ULL << 31);
	cast_bv = rz_float_cast_sint(f80_val, 32, RZ_FLOAT_RMODE_RNE);
	mu_assert_true(rz_bv_eq(expected_bv, cast_bv), "cast-sint preserves 2^31 in ieee754-bin80");
	rz_float_free(f80_val);
	rz_bv_free(expected_bv);
	rz_bv_free(cast_bv);

	mu_end;
}

bool f80_ieee_add_test(void) {
	RzFloat *x_f80 = new_f80_from_bytes("\x40\x00\xa6\x5f\x8f\x48\x12\x44\xca\x0b");
	RzFloat *y_f80 = new_f80_from_bytes("\x3f\xfd\xc4\xf4\x67\x6e\x7d\x93\x40\x00");
	RzFloat *sum_f80 = rz_float_add(x_f80, y_f80, RZ_FLOAT_RMODE_RNE);
	RzFloat *expected_f80 = new_f80_from_bytes("\x40\x00\xbe\xfe\x1c\x35\xe1\xf7\x32\x0b");
	mu_assert_false(rz_float_cmp(sum_f80, expected_f80), "Add 80-bit floats");

	rz_float_free(x_f80);
	rz_float_free(y_f80);
	rz_float_free(sum_f80);
	rz_float_free(expected_f80);

	mu_end;
}

bool f80_ieee_sub_test(void) {
	RzFloat *x_f80 = new_f80_from_bytes("\x40\x00\xa6\x5f\x8f\x48\x12\x44\xca\x0b");
	RzFloat *y_f80 = new_f80_from_bytes("\x3f\xfd\xc4\xf4\x67\x6e\x7d\x93\x40\x00");
	RzFloat *diff_f80 = rz_float_sub(x_f80, y_f80, RZ_FLOAT_RMODE_RNE);
	RzFloat *expected_f80 = new_f80_from_bytes("\x40\x00\x8d\xc1\x02\x5a\x42\x92\x62\x0b");
	mu_assert_false(rz_float_cmp(diff_f80, expected_f80), "Subtract 80-bit floats");

	rz_float_free(x_f80);
	rz_float_free(y_f80);
	rz_float_free(diff_f80);
	rz_float_free(expected_f80);

	mu_end;
}

bool f80_ieee_mul_test(void) {
	RzFloat *x_f80 = new_f80_from_bytes("\x40\x00\xa6\x5f\x8f\x48\x12\x44\xca\x0b");
	RzFloat *y_f80 = new_f80_from_bytes("\x3f\xfd\xc4\xf4\x67\x6e\x7d\x93\x40\x00");
	RzFloat *prod_f80 = rz_float_mul(x_f80, y_f80, RZ_FLOAT_RMODE_RNE);
	RzFloat *expected_f80 = new_f80_from_bytes("\x3f\xff\x80\x00\x00\x00\x00\x00\x00\x00");
	mu_assert_false(rz_float_cmp(prod_f80, expected_f80), "Multiply 80-bit floats");

	rz_float_free(x_f80);
	rz_float_free(y_f80);
	rz_float_free(prod_f80);
	rz_float_free(expected_f80);

	mu_end;
}

bool f80_ieee_div_test(void) {
	RzFloat *x_f80 = new_f80_from_bytes("\x3f\xff\x80\x00\x00\x00\x00\x00\x00\x00");
	RzFloat *y_f80 = new_f80_from_bytes("\xbf\xfd\xc4\xf4\x67\x6e\x7d\x93\x40\x00");
	RzFloat *quot_f80 = rz_float_div(x_f80, y_f80, RZ_FLOAT_RMODE_RNE);
	RzFloat *expected_f80 = new_f80_from_bytes("\xc0\x00\xa6\x5f\x8f\x48\x12\x44\xca\x0b");
	mu_assert_false(rz_float_cmp(quot_f80, expected_f80), "Divide 80-bit floats");

	rz_float_free(x_f80);
	rz_float_free(y_f80);
	rz_float_free(quot_f80);
	rz_float_free(expected_f80);

	mu_end;
}

bool f128_ieee_div_test(void) {
	RzFloat *x_f128 = rz_float_new_from_f128(0.0l);
	RzFloat *y_f128 = rz_float_new_from_f128(0.0l);
	RzFloat *quot_f128 = rz_float_div(x_f128, y_f128, RZ_FLOAT_RMODE_RNE);
	rz_bv_rshift(quot_f128->s, 110);
	RzBitVector *exp = rz_bv_new_from_ut64(18, 0x1ffff);
	mu_assert_false(rz_bv_eq(quot_f128->s, exp), "Divide 128-bit 0.0/0.0");

	rz_float_free(x_f128);
	rz_float_free(y_f128);
	rz_float_free(quot_f128);
	rz_bv_free(exp);

	mu_end;
}

bool f80_ieee_sqrt_test(void) {
	RzFloat *x_f80 = new_f80_from_bytes("\x3f\xff\xab\x27\x32\x90\xa7\x8b\x0c\x29");
	RzFloat *sqrt_f80 = rz_float_sqrt(x_f80, RZ_FLOAT_RMODE_RNE);
	RzFloat *expected_f80 = new_f80_from_bytes("\x3f\xff\x94\x03\x1c\xc0\x8d\xdc\xfb\xb5");
	mu_assert_false(rz_float_cmp(sqrt_f80, expected_f80), "Square root 80-bit floats");

	rz_float_free(x_f80);
	rz_float_free(sqrt_f80);
	rz_float_free(expected_f80);

	mu_end;
}

bool f80_ieee_cast_test(void) {
	/* To 80-bit */
	RzFloat *old_f = rz_float_new_from_f64(14.285714285714286);
	RzFloat *expect_f = new_f80_from_bytes("\x40\x02\xe4\x92\x49\x24\x92\x49\x28\x00");
	RzFloat *new_cast = rz_float_convert(old_f, RZ_FLOAT_IEEE754_BIN_80, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect_f, new_cast), "test convert 14.285714285714286d to 14.2857142857142864756l");
	rz_float_free(old_f);
	rz_float_free(expect_f);
	rz_float_free(new_cast);

	/* From 80-bit */
	old_f = new_f80_from_bytes("\x40\x02\xd5\xeb\x85\x1e\xb8\x51\xeb\x85");
	expect_f = rz_float_new_from_f32(13.37f);
	new_cast = rz_float_convert(old_f, RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(expect_f, new_cast), "test convert 13.37l to 13.37f");
	rz_float_free(old_f);
	rz_float_free(expect_f);
	rz_float_free(new_cast);

	/* From 80-bit to 80-bit (should lead to the same value) */
	old_f = new_f80_from_bytes("\x40\x2c\xf2\x89\xd9\x1f\x66\x9a\xbf\x92");
	new_cast = rz_float_convert(old_f, RZ_FLOAT_IEEE754_BIN_80, RZ_FLOAT_RMODE_RNE);
	mu_assert_false(rz_float_cmp(old_f, new_cast), "test convert 66668466788774.6870804l to itself");
	rz_float_free(old_f);
	rz_float_free(new_cast);

	mu_end;
}

bool all_tests() {
	/* TinyCC builds use process-global SoftFloat state because THREAD_LOCAL is
	 * empty, so the thread-isolation test is intentionally excluded. */
#if !defined(__TINYC__)
	mu_run_test(ext80_rounding_precision_thread_local_test);
#endif
	mu_run_test(rz_float_new_from_hex_test);
	mu_run_test(f32_ieee_format_test);
	mu_run_test(rz_float_detect_spec_test);
	mu_run_test(rz_float_set_from_inf_invalid_format_test);
	mu_run_test(f16_ieee_arithmetic_test);
	mu_run_test(f32_ieee_add_test);
	mu_run_test(f32_ieee_sub_test);
	mu_run_test(f32_ieee_mul_test);
	mu_run_test(f32_ieee_div_test);
	mu_run_test(f32_ieee_fma_test);
	mu_run_test(rz_float_trunc_test);
	mu_run_test(rz_float_abs_test);
	mu_run_test(f32_ieee_round_test);
	mu_run_test(f32_ieee_sqrt_test);
	mu_run_test(f32_ieee_rem_test);
	mu_run_test(f32_ieee_mod_test);
	mu_run_test(f32_ieee_special_num_test);
	mu_run_test(f32_ieee_neg_test);
	mu_run_test(float_load_from_bitvector);
	mu_run_test(float_print_num);
	mu_run_test(f32_ieee_format_extra_test);
	mu_run_test(f32_ieee_cmp_test);
	mu_run_test(f32_ieee_generating_op_test);
	mu_run_test(f32_new_round_test);
	mu_run_test(f32_ieee_fround_test);
	mu_run_test(f32_ieee_cast_test);
	mu_run_test(f80_ieee_cast_sint_test);
	mu_run_test(f80_ieee_cast_sint_large_test);
	mu_run_test(float_cast_sint_below_one_test);
	mu_run_test(float_convert_range_test);
	mu_run_test(f80_ieee_special_num_test);
	mu_run_test(f80_ieee_add_test);
	mu_run_test(f80_ieee_sub_test);
	mu_run_test(f80_ieee_mul_test);
	mu_run_test(f80_ieee_div_test);
	mu_run_test(f80_ieee_sqrt_test);
	mu_run_test(f80_ieee_cast_test);
	mu_run_test(float_convert_snan_test);
	mu_run_test(float_convert_nan_payload_test);
	mu_run_test(float_convert_nan_roundtrip_test);
	mu_run_test(float_convert_nan_formats_test);
	mu_run_test(float_convert_nan_narrow_payload_test);
	mu_run_test(float_convert_nan_rounding_mode_test);
	mu_run_test(float_convert_noncanonical_nan_test);
	mu_run_test(f80_ieee_fma_test);
	mu_run_test(f128_ieee_div_test);
	return tests_passed != tests_run;
}

mu_main(all_tests)
