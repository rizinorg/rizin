// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_il.h>
#include <rz_util.h>
#include "minunit.h"

typedef struct {
	ut64 base;
	const ut8 *data;
	size_t len;
} TestRoMem;

static bool test_ro_read(ut64 addr, RZ_OUT RZ_NONNULL ut8 *buf, size_t len, RZ_NULLABLE void *user) {
	const TestRoMem *m = user;
	if (!m || addr < m->base || UT64_ADD_OVFCHK(addr, len)) {
		return false;
	}
	ut64 off = addr - m->base;
	if (off > m->len || len > m->len - off) {
		return false;
	}
	memcpy(buf, m->data + off, len);
	return true;
}

bool test_known_bits_basic(void) {
	RzILAbsVal a, b;
	rz_il_abs_val_init_known_bits(&a, 32, 0x0000ff00ULL, 0x0000000fULL);
	rz_il_abs_val_init_const(&b, 32, 0x000000f0ULL);
	rz_il_abs_val_eval_binop(RZ_IL_OP_LOGOR, &a, &b);
	/* low byte must now be all ones (0xff), second byte still known zeros (0xff00) */
	mu_assert_eq(a.kind, RZ_IL_ABS_KNOWN_BITS, "kind");
	mu_assert_eq(a.data.bits.ones, 0x000000ffULL, "ones after OR");
	mu_assert_eq(a.data.bits.zeros, 0x0000ff00ULL, "zeros after OR");
	mu_assert_false(rz_il_abs_val_is_const_u64(&a, NULL), "not full constant yet");

	/* Masking off unknown upper 16 bits yields concrete constant 0x000000ff */
	RzILAbsVal mask;
	rz_il_abs_val_init_const(&mask, 32, 0x0000ffffULL);
	rz_il_abs_val_eval_binop(RZ_IL_OP_LOGAND, &a, &mask);
	ut64 c = 0;
	mu_assert_true(rz_il_abs_val_is_const_u64(&a, &c), "masked value is constant");
	mu_assert_eq(c, 0x000000ffULL, "constant value");

	rz_il_abs_val_fini(&a);
	rz_il_abs_val_fini(&b);
	rz_il_abs_val_fini(&mask);
	mu_end;
}

bool test_known_bits_add_sub_soundness(void) {
	/* Exhaustive 4-bit soundness check for ADD and SUB over representative partial masks */
	const ut64 masks[4] = { 0x0, 0x3, 0xa, 0xf };
	for (size_t i = 0; i < 4; i++) {
		for (size_t j = 0; j < 4; j++) {
			ut64 z1 = masks[i] & 0x5;
			ut64 o1 = masks[i] & 0xa;
			ut64 z2 = masks[j] & 0x6;
			ut64 o2 = masks[j] & 0x9;

			RzILAbsVal a, b, sum, diff;
			rz_il_abs_val_init_known_bits(&a, 4, z1, o1);
			rz_il_abs_val_init_known_bits(&b, 4, z2, o2);
			rz_il_abs_val_copy(&sum, &a);
			rz_il_abs_val_copy(&diff, &a);
			rz_il_abs_val_eval_binop(RZ_IL_OP_ADD, &sum, &b);
			rz_il_abs_val_eval_binop(RZ_IL_OP_SUB, &diff, &b);

			for (ut64 x = 0; x < 16; x++) {
				if ((x & o1) != o1 || ((~x) & z1) != z1) {
					continue;
				}
				for (ut64 y = 0; y < 16; y++) {
					if ((y & o2) != o2 || ((~y) & z2) != z2) {
						continue;
					}
					ut64 s = (x + y) & 0xf;
					ut64 d = (x - y) & 0xf;
					if (sum.kind == RZ_IL_ABS_KNOWN_BITS) {
						mu_assert_eq(s & sum.data.bits.ones, sum.data.bits.ones, "ADD ones sound");
						mu_assert_eq((~s) & sum.data.bits.zeros, sum.data.bits.zeros, "ADD zeros sound");
					}
					if (diff.kind == RZ_IL_ABS_KNOWN_BITS) {
						mu_assert_eq(d & diff.data.bits.ones, diff.data.bits.ones, "SUB ones sound");
						mu_assert_eq((~d) & diff.data.bits.zeros, diff.data.bits.zeros, "SUB zeros sound");
					}
				}
			}
		}
	}
	mu_end;
}

bool test_known_bits_comparisons_and_shifts(void) {
	/* (x & 1) == 2 is always false even when x is TOP */
	RzILAbsVal x, one, two;
	rz_il_abs_val_init_top(&x, 32);
	rz_il_abs_val_init_const(&one, 32, 1);
	rz_il_abs_val_init_const(&two, 32, 2);
	rz_il_abs_val_eval_binop(RZ_IL_OP_LOGAND, &x, &one);
	rz_il_abs_val_eval_binop(RZ_IL_OP_EQ, &x, &two);
	mu_assert_false(rz_il_abs_val_may_be_bool(&x, true), "(x & 1) == 2 cannot be true");
	mu_assert_true(rz_il_abs_val_may_be_bool(&x, false), "(x & 1) == 2 must be false");

	/* ULE: (x & 0x7) <= 7 is always true */
	RzILAbsVal u, m7;
	rz_il_abs_val_init_top(&u, 32);
	rz_il_abs_val_init_const(&m7, 32, 7);
	rz_il_abs_val_eval_binop(RZ_IL_OP_LOGAND, &u, &m7);
	rz_il_abs_val_eval_binop(RZ_IL_OP_ULE, &u, &m7);
	mu_assert_true(rz_il_abs_val_may_be_bool(&u, true), "(x & 7) <= 7 must be true");
	mu_assert_false(rz_il_abs_val_may_be_bool(&u, false), "(x & 7) <= 7 cannot be false");

	/* Shift left by 3 introduces 3 trailing zero bits */
	RzILAbsVal sh, sh_amt, f0;
	rz_il_abs_val_init_top(&sh, 32);
	rz_il_abs_val_init_const(&sh_amt, 32, 3);
	rz_il_abs_val_init_const_bool(&f0, false);
	rz_il_abs_val_eval_shift(false, &sh, &sh_amt, &f0);
	mu_assert_eq(sh.kind, RZ_IL_ABS_KNOWN_BITS, "shift produces known bits");
	mu_assert_eq(sh.data.bits.zeros, 0x7ULL, "3 low zero bits");
	RzILAbsVal lsb;
	rz_il_abs_val_copy(&lsb, &sh);
	rz_il_abs_val_eval_unop(RZ_IL_OP_LSB, &lsb);
	mu_assert_false(rz_il_abs_val_may_be_bool(&lsb, true), "shifted LSB is 0");
	mu_end;
}

bool test_known_bits_cast_append_and_wide(void) {
	/* Zero-extend 8-bit TOP to 32-bit -> top 24 bits known zero */
	RzILAbsVal v, f0;
	rz_il_abs_val_init_top(&v, 8);
	rz_il_abs_val_init_const_bool(&f0, false);
	rz_il_abs_val_eval_cast(32, &f0, &v);
	mu_assert_eq(v.kind, RZ_IL_ABS_KNOWN_BITS, "zext known bits");
	mu_assert_eq(v.width, 32, "zext width");
	mu_assert_eq(v.data.bits.zeros, 0xffffff00ULL, "zext high zeros");

	/* Append high=0xab (8) and low=0xcd (8) -> 0xabcd (16) */
	RzILAbsVal hi, lo;
	rz_il_abs_val_init_const(&hi, 8, 0xab);
	rz_il_abs_val_init_const(&lo, 8, 0xcd);
	rz_il_abs_val_eval_binop(RZ_IL_OP_APPEND, &lo, &hi);
	ut64 c = 0;
	mu_assert_true(rz_il_abs_val_is_const_u64(&lo, &c), "append const");
	mu_assert_eq(c, 0xabcdULL, "append value");

	/* Wide 128-bit concrete constant add + join + fini (no leaks) */
	RzBitVector *bv1 = rz_bv_new_from_ut64(128, 0x10);
	RzBitVector *bv2 = rz_bv_new_from_ut64(128, 0x22);
	RzILAbsVal w1, w2;
	mu_assert_true(rz_il_abs_val_init_bv(&w1, bv1), "init wide 1");
	mu_assert_true(rz_il_abs_val_init_bv(&w2, bv2), "init wide 2");
	rz_il_abs_val_eval_binop(RZ_IL_OP_ADD, &w1, &w2);
	RzBitVector out;
	rz_bv_init(&out, 128);
	mu_assert_true(rz_il_abs_val_to_bv(&w1, &out), "wide const result");
	mu_assert_eq(rz_bv_to_ut64(&out), 0x32ULL, "wide sum");
	rz_bv_fini(&out);
	rz_il_abs_val_fini(&w1);
	rz_il_abs_val_fini(&w2);
	rz_bv_free(bv1);
	rz_bv_free(bv2);
	mu_end;
}

bool test_state_push_add_ret_and_ro_mem(void) {
	RzILAbsState *st = rz_il_abs_state_new(64, false);
	mu_assert_notnull(st, "state_new");
	mu_assert_true(rz_il_abs_state_seed_sp(st, "rsp", 64), "seed rsp");

	/* Simulate:
	 *   push 0x401000
	 *   add qword [rsp], 0x25
	 *   ret
	 */
	RzILOpEffect *push_eff = rz_il_op_new_seq(
		rz_il_op_new_set("rsp", false,
			rz_il_op_new_sub(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 8))),
		rz_il_op_new_storew(0,
			rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(64, 0x401000ULL)));
	RzILOpEffect *add_eff = rz_il_op_new_storew(0,
		rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_add(
			rz_il_op_new_loadw(0, rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL), 64),
			rz_il_op_new_bitv_from_ut64(64, 0x25ULL)));
	RzILOpEffect *ret_eff = rz_il_op_new_seqn(3,
		rz_il_op_new_set("target", true,
			rz_il_op_new_loadw(0, rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL), 64)),
		rz_il_op_new_set("rsp", false,
			rz_il_op_new_add(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 8))),
		rz_il_op_new_jmp(rz_il_op_new_var("target", RZ_IL_VAR_KIND_LOCAL)));

	RzILAbsStepResult step = { 0 };
	mu_assert_true(rz_il_abs_state_eval_effect(st, push_eff, &step), "eval push");
	mu_assert_false(step.has_jmp, "push has no jmp");
	mu_assert_true(rz_il_abs_state_eval_effect(st, add_eff, &step), "eval add [rsp]");
	mu_assert_true(rz_il_abs_state_eval_effect(st, ret_eff, &step), "eval ret");
	mu_assert_true(step.has_jmp, "ret has jmp");
	mu_assert_true(step.jmp_is_const, "ret target is proven const");
	mu_assert_eq(step.jmp_target, 0x401025ULL, "proven ret target");

	rz_il_op_effect_free(push_eff);
	rz_il_op_effect_free(add_eff);
	rz_il_op_effect_free(ret_eff);

	/* Test RO memory load vs unknown memory load */
	const ut8 ro_bytes[8] = { 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00 };
	TestRoMem ro = { .base = 0x500000ULL, .data = ro_bytes, .len = sizeof(ro_bytes) };
	rz_il_abs_state_set_ro_mem(st, test_ro_read, &ro);

	RzILOpPure *ld_ro = rz_il_op_new_loadw(0, rz_il_op_new_bitv_from_ut64(64, 0x500000ULL), 64);
	RzILOpPure *ld_unmapped = rz_il_op_new_loadw(0, rz_il_op_new_bitv_from_ut64(64, 0x600000ULL), 64);
	RzILAbsVal v_ro, v_unm;
	rz_il_abs_state_eval_pure(st, ld_ro, &v_ro);
	rz_il_abs_state_eval_pure(st, ld_unmapped, &v_unm);
	ut64 c = 0;
	mu_assert_true(rz_il_abs_val_is_const_u64(&v_ro, &c), "ro load is const");
	mu_assert_eq(c, 0x12345678ULL, "ro load value");
	mu_assert_true(rz_il_abs_val_is_top(&v_unm), "unmapped load is TOP");

	rz_il_abs_val_fini(&v_ro);
	rz_il_abs_val_fini(&v_unm);
	rz_il_op_pure_free(ld_ro);
	rz_il_op_pure_free(ld_unmapped);
	rz_il_abs_state_free(st);
	mu_end;
}

bool test_state_opaque_predicates_and_branch(void) {
	RzILAbsState *st = rz_il_abs_state_new(64, false);
	mu_assert_notnull(st, "state_new");

	/* Opaque: branch(is_zero(rax ^ rax), jmp(0x402000), empty) -> always taken */
	RzILOpEffect *br1 = rz_il_op_new_branch(
		rz_il_op_new_is_zero(
			rz_il_op_new_log_xor(
				rz_il_op_new_unsigned(64, rz_il_op_new_var("rax", RZ_IL_VAR_KIND_GLOBAL)),
				rz_il_op_new_unsigned(64, rz_il_op_new_var("rax", RZ_IL_VAR_KIND_GLOBAL)))),
		rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(64, 0x402000ULL)),
		rz_il_op_new_empty());
	RzILAbsStepResult step = { 0 };
	mu_assert_true(rz_il_abs_state_eval_effect(st, br1, &step), "eval opaque xor");
	mu_assert_true(step.has_branch, "has_branch");
	mu_assert_true(step.branch_known, "opaque xor branch proven");
	mu_assert_true(step.branch_taken, "opaque xor always taken");
	mu_assert_true(step.has_jmp && step.jmp_is_const, "proven taken target");
	mu_assert_eq(step.jmp_target, 0x402000ULL, "taken target addr");
	rz_il_op_effect_free(br1);

	/* Opaque: ((rbx * (rbx - 1)) & 1) == 0 -> always true */
	RzILOpPure *prod = rz_il_op_new_mul(
		rz_il_op_new_var("rbx", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_sub(
			rz_il_op_new_var("rbx", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(64, 1)));
	RzILOpPure *even_cond = rz_il_op_new_eq(
		rz_il_op_new_log_and(prod, rz_il_op_new_bitv_from_ut64(64, 1)),
		rz_il_op_new_bitv_from_ut64(64, 0));
	RzILAbsVal out;
	rz_il_abs_state_eval_pure(st, even_cond, &out);
	mu_assert_true(rz_il_abs_val_may_be_bool(&out, true), "x*(x-1) even true");
	mu_assert_false(rz_il_abs_val_may_be_bool(&out, false), "x*(x-1) even never false");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(even_cond);

	/* Non-opaque: branch(is_zero(rcx), jmp(0x403000), empty) -> unknown */
	RzILOpEffect *br2 = rz_il_op_new_branch(
		rz_il_op_new_is_zero(rz_il_op_new_var("rcx", RZ_IL_VAR_KIND_GLOBAL)),
		rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(64, 0x403000ULL)),
		rz_il_op_new_empty());
	mu_assert_true(rz_il_abs_state_eval_effect(st, br2, &step), "eval non-opaque");
	mu_assert_true(step.has_branch, "non-opaque has_branch");
	mu_assert_false(step.branch_known, "non-opaque condition stays unknown");
	rz_il_op_effect_free(br2);

	rz_il_abs_state_free(st);
	mu_end;
}

bool test_state_join_and_invalidation(void) {
	RzILAbsState *s1 = rz_il_abs_state_new(64, false);
	RzILAbsState *s2 = rz_il_abs_state_new(64, false);
	mu_assert_notnull(s1, "s1");
	mu_assert_notnull(s2, "s2");

	RzILAbsVal v1, v2;
	rz_il_abs_val_init_const(&v1, 32, 0x10);
	rz_il_abs_val_init_const(&v2, 32, 0x14);
	rz_il_abs_state_set_global(s1, "eax", &v1);
	rz_il_abs_state_set_global(s2, "eax", &v2);
	mu_assert_true(rz_il_abs_state_join(s1, s2), "join changes s1");

	const RzILAbsVal *joined = rz_il_abs_state_get_global(s1, "eax");
	mu_assert_notnull(joined, "joined eax retains known bits");
	mu_assert_eq(joined->data.bits.ones, 0x10ULL, "common 1-bit preserved");
	mu_assert_eq(joined->data.bits.zeros, (~0x14ULL) & 0xffffffffULL, "common 0-bits preserved");

	/* Unknown store invalidates stack slots conservatively */
	rz_il_abs_state_seed_sp(s1, "rsp", 64);
	RzILOpEffect *st_known = rz_il_op_new_storew(0,
		rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_bitv_from_ut64(64, 0xdeadbeefULL));
	RzILOpEffect *st_unk = rz_il_op_new_storew(0,
		rz_il_op_new_var("rdi", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_bitv_from_ut64(64, 0));
	mu_assert_true(rz_il_abs_state_eval_effect(s1, st_known, NULL), "store known");
	mu_assert_true(rz_il_abs_state_eval_effect(s1, st_unk, NULL), "store unknown addr");

	RzILOpPure *ld_sp = rz_il_op_new_loadw(0, rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL), 64);
	RzILAbsVal after;
	rz_il_abs_state_eval_pure(s1, ld_sp, &after);
	mu_assert_true(rz_il_abs_val_is_top(&after), "unknown store invalidated stack slot");

	rz_il_abs_val_fini(&after);
	rz_il_op_pure_free(ld_sp);
	rz_il_op_effect_free(st_known);
	rz_il_op_effect_free(st_unk);
	rz_il_abs_state_free(s1);
	rz_il_abs_state_free(s2);
	mu_end;
}

bool test_extra_ops_and_formatting(void) {
	/* Bool ops, INV, NEG, SLE, DIV/MOD/SDIV/SMOD, as_str */
	RzILAbsVal bt, bf, btop;
	rz_il_abs_val_init_const_bool(&bt, true);
	rz_il_abs_val_init_const_bool(&bf, false);
	rz_il_abs_val_init_bool(&btop, true, true);
	mu_assert_true(rz_il_abs_val_is_top(&btop), "top bool");

	RzILAbsVal r;
	rz_il_abs_val_copy(&r, &bt);
	rz_il_abs_val_eval_binop(RZ_IL_OP_AND, &r, &bf);
	mu_assert_false(rz_il_abs_val_may_be_bool(&r, true), "true && false");
	rz_il_abs_val_eval_binop(RZ_IL_OP_OR, &r, &bt);
	mu_assert_true(rz_il_abs_val_may_be_bool(&r, true), "false || true");
	rz_il_abs_val_eval_binop(RZ_IL_OP_XOR, &r, &bt);
	mu_assert_false(rz_il_abs_val_may_be_bool(&r, true), "true ^ true");
	rz_il_abs_val_eval_unop(RZ_IL_OP_INV, &r);
	mu_assert_true(rz_il_abs_val_may_be_bool(&r, true), "!false");

	/* NEG & LOGNOT & MSB & IS_ZERO */
	RzILAbsVal n;
	rz_il_abs_val_init_const(&n, 8, 1);
	rz_il_abs_val_eval_unop(RZ_IL_OP_NEG, &n);
	ut64 c = 0;
	mu_assert_true(rz_il_abs_val_is_const_u64(&n, &c), "neg const");
	mu_assert_eq(c, 0xffULL, "-1 in 8-bit");
	RzILAbsVal msb;
	rz_il_abs_val_copy(&msb, &n);
	rz_il_abs_val_eval_unop(RZ_IL_OP_MSB, &msb);
	mu_assert_true(rz_il_abs_val_may_be_bool(&msb, true), "msb(-1)==1");
	rz_il_abs_val_eval_unop(RZ_IL_OP_LOGNOT, &n);
	mu_assert_true(rz_il_abs_val_is_const_u64(&n, &c) && c == 0, "~0xff == 0");
	rz_il_abs_val_eval_unop(RZ_IL_OP_IS_ZERO, &n);
	mu_assert_true(rz_il_abs_val_may_be_bool(&n, true), "is_zero(0)");

	/* SLE: negative known-msb <= positive known-msb0 */
	RzILAbsVal neg_v, pos_v;
	rz_il_abs_val_init_known_bits(&neg_v, 8, 0, 0x80);
	rz_il_abs_val_init_known_bits(&pos_v, 8, 0x80, 0);
	rz_il_abs_val_eval_binop(RZ_IL_OP_SLE, &neg_v, &pos_v);
	mu_assert_true(rz_il_abs_val_may_be_bool(&neg_v, true), "neg <= pos");
	mu_assert_false(rz_il_abs_val_may_be_bool(&neg_v, false), "neg <= pos never false");

	/* DIV / MOD / SDIV / SMOD / MUL */
	RzILAbsVal d1, d2, d0;
	rz_il_abs_val_init_const(&d1, 32, 20);
	rz_il_abs_val_init_const(&d2, 32, 6);
	rz_il_abs_val_init_const(&d0, 32, 0);
	rz_il_abs_val_eval_binop(RZ_IL_OP_DIV, &d1, &d2);
	mu_assert_true(rz_il_abs_val_is_const_u64(&d1, &c) && c == 3, "20/6==3");
	rz_il_abs_val_eval_binop(RZ_IL_OP_DIV, &d1, &d0);
	mu_assert_true(rz_il_abs_val_is_const_u64(&d1, &c) && c == 0xffffffffULL, "div by 0");
	rz_il_abs_val_init_const(&d1, 32, 20);
	rz_il_abs_val_eval_binop(RZ_IL_OP_MOD, &d1, &d2);
	mu_assert_true(rz_il_abs_val_is_const_u64(&d1, &c) && c == 2, "20%6==2");
	rz_il_abs_val_init_const(&d1, 8, 0xf6); /* -10 */
	rz_il_abs_val_init_const(&d2, 8, 3);
	rz_il_abs_val_eval_binop(RZ_IL_OP_SDIV, &d1, &d2);
	mu_assert_true(rz_il_abs_val_is_const_u64(&d1, &c) && c == 0xfdULL, "-10/3==-3");
	rz_il_abs_val_init_const(&d1, 8, 0xf6);
	rz_il_abs_val_eval_binop(RZ_IL_OP_SMOD, &d1, &d2);
	mu_assert_true(rz_il_abs_val_is_const_u64(&d1, &c) && c == 0xffULL, "-10%3==-1");

	/* Stack-offset arithmetic & stack pointer spill/reload */
	RzILAbsState *st = rz_il_abs_state_new(64, false);
	mu_assert_notnull(st, "state");
	rz_il_abs_state_seed_sp(st, "rsp", 64);
	RzILOpEffect *spill_sp = rz_il_op_new_seq(
		rz_il_op_new_storew(0, rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL)),
		rz_il_op_new_set("rax", false,
			rz_il_op_new_sub(
				rz_il_op_new_loadw(0, rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL), 64),
				rz_il_op_new_sub(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
					rz_il_op_new_bitv_from_ut64(64, 16)))));
	mu_assert_true(rz_il_abs_state_eval_effect(st, spill_sp, NULL), "spill sp");
	const RzILAbsVal *rax = rz_il_abs_state_get_global(st, "rax");
	mu_assert_notnull(rax, "rax");
	mu_assert_true(rz_il_abs_val_is_const_u64(rax, &c) && c == 16, "SP - (SP - 16) == 16");
	rz_il_op_effect_free(spill_sp);

	/* LET + ITE + complement pairs */
	RzILOpPure *let_op = rz_il_op_new_let("t",
		rz_il_op_new_log_and(
			rz_il_op_new_unsigned(64, rz_il_op_new_var("rdx", RZ_IL_VAR_KIND_GLOBAL)),
			rz_il_op_new_log_not(rz_il_op_new_unsigned(64, rz_il_op_new_var("rdx", RZ_IL_VAR_KIND_GLOBAL)))),
		rz_il_op_new_ite(rz_il_op_new_is_zero(rz_il_op_new_var("t", RZ_IL_VAR_KIND_LOCAL_PURE)),
			rz_il_op_new_bitv_from_ut64(32, 0x42),
			rz_il_op_new_bitv_from_ut64(32, 0x99)));
	RzILAbsVal lout;
	rz_il_abs_state_eval_pure(st, let_op, &lout);
	mu_assert_true(rz_il_abs_val_is_const_u64(&lout, &c) && c == 0x42, "let+ite+and_not");
	rz_il_abs_val_fini(&lout);
	rz_il_op_pure_free(let_op);

	/* as_str formatting across kinds */
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	RzILAbsVal spv;
	rz_il_abs_val_init_stack_off(&spv, 64, -8);
	mu_assert_true(rz_il_abs_val_as_str(&spv, &sb), "as_str stack");
	mu_assert_streq(rz_strbuf_get(&sb), "SP-0x8", "stack str");
	rz_strbuf_fini(&sb);

	rz_il_abs_state_free(st);
	mu_end;
}

bool test_wide_and_edge_coverage(void) {
	/* Wide (>64-bit) copy, join, unop, binop, cast, shift, as_str */
	RzBitVector *b1 = rz_bv_new_from_ut64(128, 0x10);
	RzBitVector *b2 = rz_bv_new_from_ut64(128, 0x14);
	RzILAbsVal w1, w2, wcopy;
	mu_assert_true(rz_il_abs_val_init_bv(&w1, b1), "w1");
	mu_assert_true(rz_il_abs_val_init_bv(&w2, b2), "w2");
	mu_assert_true(rz_il_abs_val_copy(&wcopy, &w1), "wcopy");
	mu_assert_true(rz_il_abs_val_copy(&wcopy, &wcopy), "self copy");

	/* Wide unops */
	RzILAbsVal wu;
	rz_il_abs_val_copy(&wu, &w1);
	rz_il_abs_val_eval_unop(RZ_IL_OP_LOGNOT, &wu);
	rz_il_abs_val_eval_unop(RZ_IL_OP_NEG, &wu);
	rz_il_abs_val_fini(&wu);
	rz_il_abs_val_copy(&wu, &w1);
	rz_il_abs_val_eval_unop(RZ_IL_OP_IS_ZERO, &wu);
	mu_assert_false(rz_il_abs_val_may_be_bool(&wu, true), "wide !is_zero");
	rz_il_abs_val_copy(&wu, &w1);
	rz_il_abs_val_eval_unop(RZ_IL_OP_LSB, &wu);
	mu_assert_false(rz_il_abs_val_may_be_bool(&wu, true), "wide lsb==0");
	rz_il_abs_val_copy(&wu, &w1);
	rz_il_abs_val_eval_unop(RZ_IL_OP_MSB, &wu);
	mu_assert_false(rz_il_abs_val_may_be_bool(&wu, true), "wide msb==0");

	/* Wide binops, cast, shift */
	const RzILOpPureCode wops[] = {
		RZ_IL_OP_SUB, RZ_IL_OP_MUL, RZ_IL_OP_DIV, RZ_IL_OP_MOD,
		RZ_IL_OP_LOGAND, RZ_IL_OP_LOGOR, RZ_IL_OP_LOGXOR,
		RZ_IL_OP_EQ, RZ_IL_OP_ULE, RZ_IL_OP_SLE
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(wops); i++) {
		RzILAbsVal tmp;
		rz_il_abs_val_copy(&tmp, &w2);
		rz_il_abs_val_eval_binop(wops[i], &tmp, &w1);
		rz_il_abs_val_fini(&tmp);
	}
	RzILAbsVal sh, f0;
	rz_il_abs_val_init_const(&sh, 32, 2);
	rz_il_abs_val_init_const_bool(&f0, false);
	rz_il_abs_val_eval_shift(false, &wcopy, &sh, &f0);
	rz_il_abs_val_eval_shift(true, &wcopy, &sh, &f0);
	rz_il_abs_val_eval_cast(64, &f0, &wcopy);
	ut64 c = 0;
	mu_assert_true(rz_il_abs_val_is_const_u64(&wcopy, &c) && c == 0x10, "wide shift+cast");

	/* Wide join & as_str */
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	mu_assert_true(rz_il_abs_val_as_str(&w1, &sb), "wide const str");
	mu_assert_true(rz_il_abs_val_join(&w1, &w2), "wide join");
	mu_assert_true(rz_il_abs_val_as_str(&w1, &sb), "wide partial str");
	RzILAbsVal topv, kbv, bv;
	rz_il_abs_val_init_top(&topv, 32);
	rz_il_abs_val_init_known_bits(&kbv, 32, 0xf0, 0x0f);
	rz_il_abs_val_init_const_bool(&bv, true);
	rz_il_abs_val_as_str(&topv, &sb);
	rz_il_abs_val_as_str(&kbv, &sb);
	rz_il_abs_val_as_str(&bv, &sb);
	rz_il_abs_val_init_const_bool(&bv, false);
	rz_il_abs_val_as_str(&bv, &sb);
	rz_strbuf_fini(&sb);

	/* Trailing zero preservation on MUL with TOP operand */
	RzILAbsVal mx, my;
	rz_il_abs_val_init_known_bits(&mx, 32, 0x3, 0); /* multiple of 4 */
	rz_il_abs_val_init_top(&my, 32);
	rz_il_abs_val_eval_binop(RZ_IL_OP_MUL, &mx, &my);
	mu_assert_eq(mx.kind, RZ_IL_ABS_KNOWN_BITS, "mul preserves trailing zeros");
	mu_assert_eq(mx.data.bits.zeros, 0x3ULL, "2 trailing zeros");

	/* Effects: BLK, STORE (byte), false-taken BRANCH, REPEAT/GOTO unmodeled */
	RzILAbsState *st = rz_il_abs_state_new(64, true); /* also exercise big-endian stack */
	mu_assert_notnull(st, "be state");
	rz_il_abs_state_seed_sp(st, "sp", 64);
	RzILOpEffect *blk = rz_il_op_new_blk("b0",
		rz_il_op_new_store(0, rz_il_op_new_var("sp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(8, 0x5a)),
		rz_il_op_new_branch(rz_il_op_new_b0(),
			rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(64, 0x1000)),
			rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(64, 0x2000))));
	RzILAbsStepResult step = { 0 };
	mu_assert_true(rz_il_abs_state_eval_effect(st, blk, &step), "eval blk");
	mu_assert_true(step.has_branch && step.branch_known && !step.branch_taken, "false branch taken");
	mu_assert_true(step.has_jmp && step.jmp_is_const && step.jmp_target == 0x2000, "false jmp target");
	rz_il_op_effect_free(blk);

	RzILOpPure *ldb = rz_il_op_new_load(0, rz_il_op_new_var("sp", RZ_IL_VAR_KIND_GLOBAL));
	RzILAbsVal bv_out;
	rz_il_abs_state_eval_pure(st, ldb, &bv_out);
	mu_assert_true(rz_il_abs_val_is_const_u64(&bv_out, &c) && c == 0x5a, "be stack byte load");
	rz_il_abs_val_fini(&bv_out);
	rz_il_op_pure_free(ldb);

	RzILOpEffect *rep = rz_il_op_new_repeat(rz_il_op_new_b0(), rz_il_op_new_nop());
	mu_assert_true(rz_il_abs_state_eval_effect(st, rep, &step), "eval repeat");
	mu_assert_true(step.unmodeled, "repeat flagged unmodeled");
	rz_il_op_effect_free(rep);

	/* APPEND with an untyped TOP high operand (e.g. x86 shr pattern) must stay TOP(0),
	 * never collapsing to the 1-bit low operand width and falsely folding shift to 0. */
	RzILAbsVal app_low, app_high, sh_amt, fill0;
	rz_il_abs_val_init_const(&app_low, 1, 0);
	rz_il_abs_val_init_top(&app_high, 0);
	rz_il_abs_val_eval_binop(RZ_IL_OP_APPEND, &app_low, &app_high);
	mu_assert_true(rz_il_abs_val_is_top(&app_low) && app_low.width == 0,
		"append with untyped TOP keeps width=0");
	rz_il_abs_val_init_const(&sh_amt, 8, 6);
	rz_il_abs_val_init_const_bool(&fill0, false);
	rz_il_abs_val_eval_shift(true, &app_low, &sh_amt, &fill0);
	mu_assert_true(rz_il_abs_val_is_top(&app_low), "shr of untyped TOP stays TOP (never 0)");

	rz_il_abs_state_free(st);
	rz_il_abs_val_fini(&w1);
	rz_il_abs_val_fini(&w2);
	rz_il_abs_val_fini(&wcopy);
	rz_bv_free(b1);
	rz_bv_free(b2);
	mu_end;
}

static RzILOpPure *build_nested_ite(ut32 depth) {
	if (depth == 0) {
		return rz_il_op_new_bitv_from_ut64(32, 0x1234);
	}
	return rz_il_op_new_ite(
		rz_il_op_new_var("cond", RZ_IL_VAR_KIND_GLOBAL),
		build_nested_ite(depth - 1),
		build_nested_ite(depth - 1));
}

static RzILOpEffect *build_nested_branch(ut32 depth) {
	if (depth == 0) {
		return rz_il_op_new_set("r0", false, rz_il_op_new_bitv_from_ut64(64, 1));
	}
	return rz_il_op_new_branch(
		rz_il_op_new_var("cond", RZ_IL_VAR_KIND_GLOBAL),
		build_nested_branch(depth - 1),
		build_nested_branch(depth - 1));
}

bool test_review_regression_fixes(void) {
	ut64 c = 0;

	/* 1. STOREW with unknown width (TOP(0)) AND unknown addr must invalidate stack;
	 *    non-zero mem STOREW must leave stack untouched. */
	RzILAbsState *st = rz_il_abs_state_new(64, false);
	mu_assert_notnull(st, "state_new");
	rz_il_abs_state_seed_sp(st, "rsp", 64);

	RzILOpEffect *st_slot = rz_il_op_new_storew(0,
		rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_bitv_from_ut64(64, 0x11223344ULL));
	mu_assert_true(rz_il_abs_state_eval_effect(st, st_slot, NULL), "store stack slot");

	/* Non-zero mem STOREW with unknown addr/value must NOT invalidate mem 0 stack */
	RzILOpEffect *st_other_mem = rz_il_op_new_storew(1,
		rz_il_op_new_var("rdi", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_var("rsi", RZ_IL_VAR_KIND_GLOBAL));
	mu_assert_true(rz_il_abs_state_eval_effect(st, st_other_mem, NULL), "store mem 1");
	RzILOpPure *ld_sp = rz_il_op_new_loadw(0, rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL), 64);
	RzILAbsVal v;
	rz_il_abs_state_eval_pure(st, ld_sp, &v);
	mu_assert_true(rz_il_abs_val_is_const_u64(&v, &c) && c == 0x11223344ULL,
		"non-zero mem store keeps stack slot");
	rz_il_abs_val_fini(&v);

	/* mem 0 STOREW with unknown addr (rdi=TOP(0)) AND unknown value width (rsi=TOP(0)) */
	RzILOpEffect *st_unk_both = rz_il_op_new_storew(0,
		rz_il_op_new_var("rdi", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_var("rsi", RZ_IL_VAR_KIND_GLOBAL));
	mu_assert_true(rz_il_abs_state_eval_effect(st, st_unk_both, NULL), "storew unk addr+width");
	rz_il_abs_state_eval_pure(st, ld_sp, &v);
	mu_assert_true(rz_il_abs_val_is_top(&v), "storew unk addr+width invalidated stack");
	rz_il_abs_val_fini(&v);
	rz_il_op_effect_free(st_other_mem);
	rz_il_op_effect_free(st_unk_both);

	/* 2. REPEAT must havoc modified vars and stack while preserving untouched globals */
	mu_assert_true(rz_il_abs_state_eval_effect(st, st_slot, NULL), "re-store stack slot");
	RzILAbsVal init_v;
	rz_il_abs_val_init_const(&init_v, 64, 0xaaaaULL);
	rz_il_abs_state_set_global(st, "rcx", &init_v);
	rz_il_abs_val_init_const(&init_v, 64, 0xbbbbULL);
	rz_il_abs_state_set_global(st, "r8", &init_v);
	RzILOpEffect *rep = rz_il_op_new_repeat(
		rz_il_op_new_var("zf", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_seq(
			rz_il_op_new_set("rcx", false,
				rz_il_op_new_sub(rz_il_op_new_var("rcx", RZ_IL_VAR_KIND_GLOBAL),
					rz_il_op_new_bitv_from_ut64(64, 1))),
			rz_il_op_new_store(0, rz_il_op_new_var("rdi", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(8, 0))));
	RzILAbsStepResult step = { 0 };
	mu_assert_true(rz_il_abs_state_eval_effect(st, rep, &step), "eval repeat havoc");
	mu_assert_true(step.unmodeled, "repeat sets unmodeled");
	mu_assert_null(rz_il_abs_state_get_global(st, "rcx"), "repeat havoced loop var rcx");
	const RzILAbsVal *r8 = rz_il_abs_state_get_global(st, "r8");
	mu_assert_notnull(r8, "repeat kept untouched r8");
	mu_assert_true(rz_il_abs_val_is_const_u64(r8, &c) && c == 0xbbbbULL, "untouched r8 value");
	rz_il_abs_state_eval_pure(st, ld_sp, &v);
	mu_assert_true(rz_il_abs_val_is_top(&v), "repeat store invalidated stack");
	rz_il_abs_val_fini(&v);
	rz_il_op_effect_free(rep);
	rz_il_op_effect_free(st_slot);
	rz_il_op_pure_free(ld_sp);

	/* 3. 24-bit and 40-bit LOADW RO reads (LE and BE) + non-zero mem returns TOP */
	const ut8 ro_bytes[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
	TestRoMem ro = { .base = 0x700000ULL, .data = ro_bytes, .len = sizeof(ro_bytes) };
	rz_il_abs_state_set_ro_mem(st, test_ro_read, &ro);

	RzILOpPure *ld24 = rz_il_op_new_loadw(0, rz_il_op_new_bitv_from_ut64(64, 0x700000ULL), 24);
	RzILOpPure *ld40 = rz_il_op_new_loadw(0, rz_il_op_new_bitv_from_ut64(64, 0x700000ULL), 40);
	RzILOpPure *ld_mem1 = rz_il_op_new_loadw(1, rz_il_op_new_bitv_from_ut64(64, 0x700000ULL), 32);
	rz_il_abs_state_eval_pure(st, ld24, &v);
	mu_assert_true(rz_il_abs_val_is_const_u64(&v, &c) && c == 0x332211ULL, "24-bit LE RO load");
	rz_il_abs_val_fini(&v);
	rz_il_abs_state_eval_pure(st, ld40, &v);
	mu_assert_true(rz_il_abs_val_is_const_u64(&v, &c) && c == 0x5544332211ULL, "40-bit LE RO load");
	rz_il_abs_val_fini(&v);
	rz_il_abs_state_eval_pure(st, ld_mem1, &v);
	mu_assert_true(rz_il_abs_val_is_top(&v) && v.width == 32, "non-zero mem load returns TOP(32)");
	rz_il_abs_val_fini(&v);

	RzILAbsState *st_be = rz_il_abs_state_new(64, true);
	mu_assert_notnull(st_be, "st_be");
	rz_il_abs_state_set_ro_mem(st_be, test_ro_read, &ro);
	rz_il_abs_state_eval_pure(st_be, ld24, &v);
	mu_assert_true(rz_il_abs_val_is_const_u64(&v, &c) && c == 0x112233ULL, "24-bit BE RO load");
	rz_il_abs_val_fini(&v);
	rz_il_abs_state_eval_pure(st_be, ld40, &v);
	mu_assert_true(rz_il_abs_val_is_const_u64(&v, &c) && c == 0x1122334455ULL, "40-bit BE RO load");
	rz_il_abs_val_fini(&v);
	rz_il_abs_state_free(st_be);
	rz_il_op_pure_free(ld24);
	rz_il_op_pure_free(ld40);
	rz_il_op_pure_free(ld_mem1);

	/* 4. Untyped VAR same-expr identities must NOT fabricate pc_width; typed CAST still folds */
	RzILOpPure *untyped_xor = rz_il_op_new_log_xor(
		rz_il_op_new_var("es", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_var("es", RZ_IL_VAR_KIND_GLOBAL));
	rz_il_abs_state_eval_pure(st, untyped_xor, &v);
	mu_assert_true(rz_il_abs_val_is_top(&v) && v.width == 0, "untyped es^es stays TOP(0)");
	rz_il_abs_val_fini(&v);
	rz_il_op_pure_free(untyped_xor);

	RzILOpPure *typed_xor = rz_il_op_new_log_xor(
		rz_il_op_new_unsigned(16, rz_il_op_new_var("es", RZ_IL_VAR_KIND_GLOBAL)),
		rz_il_op_new_unsigned(16, rz_il_op_new_var("es", RZ_IL_VAR_KIND_GLOBAL)));
	rz_il_abs_state_eval_pure(st, typed_xor, &v);
	mu_assert_true(rz_il_abs_val_is_const_u64(&v, &c) && c == 0 && v.width == 16,
		"typed 16-bit cast^cast folds to 16-bit 0");
	rz_il_abs_val_fini(&v);
	rz_il_op_pure_free(typed_xor);

	RzILOpPure *untyped_eq = rz_il_op_new_eq(
		rz_il_op_new_var("es", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_var("es", RZ_IL_VAR_KIND_GLOBAL));
	rz_il_abs_state_eval_pure(st, untyped_eq, &v);
	mu_assert_true(v.kind == RZ_IL_ABS_BOOL && rz_il_abs_val_may_be_bool(&v, true) &&
			!rz_il_abs_val_may_be_bool(&v, false),
		"boolean identity eq(es, es) still folds to true");
	rz_il_abs_val_fini(&v);
	rz_il_op_pure_free(untyped_eq);

	/* 5. 32-bit STACK_OFF wraparound + mismatched width / non-KNOWN_BITS rejection */
	RzILAbsVal sp32, half32, c64, btrue;
	rz_il_abs_val_init_stack_off(&sp32, 32, 0);
	rz_il_abs_val_init_const(&half32, 32, 0x80000000ULL);
	rz_il_abs_val_eval_binop(RZ_IL_OP_ADD, &sp32, &half32);
	mu_assert_eq(sp32.kind, RZ_IL_ABS_STACK_OFF, "sp32 + 0x80000000 kind");
	mu_assert_eq(sp32.data.stack_delta, (st64)-0x80000000LL, "sp32 sign-extended delta");
	rz_il_abs_val_eval_binop(RZ_IL_OP_ADD, &sp32, &half32);
	mu_assert_eq(sp32.kind, RZ_IL_ABS_STACK_OFF, "sp32 wraparound kind");
	mu_assert_eq(sp32.data.stack_delta, 0, "32-bit sp wraparound returns to 0");

	rz_il_abs_val_init_const(&c64, 64, 4);
	rz_il_abs_val_eval_binop(RZ_IL_OP_ADD, &sp32, &c64);
	mu_assert_true(rz_il_abs_val_is_top(&sp32), "mismatched-width STACK_OFF + 64-bit const -> TOP");

	rz_il_abs_val_init_stack_off(&sp32, 32, 0);
	rz_il_abs_val_init_const_bool(&btrue, true);
	rz_il_abs_val_eval_binop(RZ_IL_OP_ADD, &sp32, &btrue);
	mu_assert_true(rz_il_abs_val_is_top(&sp32), "STACK_OFF + BOOL -> TOP");

	/* 6. Nested BRANCH inside unknown outer BRANCH must NOT clobber outer branch_known=false */
	RzILOpEffect *nested_br = rz_il_op_new_branch(
		rz_il_op_new_var("unk_cond", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_branch(
			rz_il_op_new_b1(),
			rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(64, 0x401000ULL)),
			rz_il_op_new_empty()),
		rz_il_op_new_branch(
			rz_il_op_new_b1(),
			rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(64, 0x402000ULL)),
			rz_il_op_new_empty()));
	memset(&step, 0, sizeof(step));
	mu_assert_true(rz_il_abs_state_eval_effect(st, nested_br, &step), "eval nested branch");
	mu_assert_true(step.has_branch, "nested branch has_branch");
	mu_assert_false(step.branch_known, "nested known branches do not clobber outer unknown branch");
	mu_assert_true(step.has_jmp && !step.jmp_is_const, "merged distinct targets not const");
	rz_il_op_effect_free(nested_br);

	/* Sequential known branches also collapse to branch_known=false */
	RzILOpEffect *seq_br = rz_il_op_new_seq(
		rz_il_op_new_branch(rz_il_op_new_b1(),
			rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(64, 0x401000ULL)),
			rz_il_op_new_empty()),
		rz_il_op_new_branch(rz_il_op_new_b0(),
			rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(64, 0x402000ULL)),
			rz_il_op_new_empty()));
	memset(&step, 0, sizeof(step));
	mu_assert_true(rz_il_abs_state_eval_effect(st, seq_br, &step), "eval seq branch");
	mu_assert_true(step.has_branch, "seq branch has_branch");
	mu_assert_false(step.branch_known, "two sequential branches -> branch_known=false");
	rz_il_op_effect_free(seq_br);

	/* 7. 64-bit LOGAND(TOP(0), 1) preserves known zero bits ~1ULL */
	RzILAbsVal top0, one64;
	rz_il_abs_val_init_top(&top0, 0);
	rz_il_abs_val_init_const(&one64, 64, 1ULL);
	rz_il_abs_val_eval_binop(RZ_IL_OP_LOGAND, &top0, &one64);
	mu_assert_eq(top0.kind, RZ_IL_ABS_KNOWN_BITS, "LOGAND(TOP(0), 1) produces known bits");
	mu_assert_eq(top0.width, 64, "LOGAND(TOP(0), 1) promoted width=64");
	mu_assert_eq(top0.data.bits.zeros, ~1ULL, "LOGAND(TOP(0), 1) known zeros ~1ULL");
	mu_assert_eq(top0.data.bits.ones, 0ULL, "LOGAND(TOP(0), 1) known ones 0");

	/* 8. Wide (>64-bit) mismatched-width rejection + APPEND with TOP(0) width */
	RzBitVector *bv128 = rz_bv_new_from_ut64(128, 0x42);
	RzILAbsVal w128, u64;
	mu_assert_true(rz_il_abs_val_init_bv(&w128, bv128), "init w128");
	rz_il_abs_val_init_const(&u64, 64, 1);
	rz_il_abs_val_eval_binop(RZ_IL_OP_ADD, &w128, &u64);
	mu_assert_true(rz_il_abs_val_is_top(&w128) && w128.width == 128,
		"wide ADD with mismatched width falls back to TOP(128)");
	rz_il_abs_val_fini(&w128);

	mu_assert_true(rz_il_abs_val_init_bv(&w128, bv128), "re-init w128");
	rz_il_abs_val_init_top(&top0, 0);
	rz_il_abs_val_eval_binop(RZ_IL_OP_APPEND, &w128, &top0);
	mu_assert_true(rz_il_abs_val_is_top(&w128) && w128.width == 0,
		"wide APPEND with TOP(0) keeps width=0");
	rz_il_abs_val_fini(&w128);
	rz_bv_free(bv128);

	/* 10. Nested ITE & BRANCH budget bound (prevents exponential blowup) + locals clearing */
	RzILOpPure *deep_ite = build_nested_ite(10); /* 2^10 = 1024 leaves, >32 splits */
	rz_il_abs_state_eval_pure(st, deep_ite, &v);
	mu_assert_true(rz_il_abs_val_is_top(&v), "nested ITE hits split budget -> TOP");
	rz_il_abs_val_fini(&v);
	rz_il_op_pure_free(deep_ite);

	rz_il_abs_val_init_const(&init_v, 64, 0x9999ULL);
	rz_il_abs_state_set_global(st, "r0", &init_v);
	RzILOpEffect *deep_br = build_nested_branch(8); /* 2^8 = 256 leaves, >32 splits */
	memset(&step, 0, sizeof(step));
	rz_il_abs_state_eval_effect(st, deep_br, &step);
	mu_assert_true(step.unmodeled, "nested BRANCH hits split budget -> unmodeled");
	mu_assert_null(rz_il_abs_state_get_global(st, "r0"), "exhausted BRANCH havocs written var");
	rz_il_op_effect_free(deep_br);

	/* Locals cleared cleanly via ht_up_clear between instruction evaluations */
	RzILOpEffect *set_loc = rz_il_op_new_set("tmp", true, rz_il_op_new_bitv_from_ut64(64, 0x77));
	RzILOpEffect *read_loc = rz_il_op_new_set("r9", false, rz_il_op_new_var("tmp", RZ_IL_VAR_KIND_LOCAL));
	mu_assert_true(rz_il_abs_state_eval_effect(st, set_loc, NULL), "eval set local");
	mu_assert_true(rz_il_abs_state_eval_effect(st, read_loc, NULL), "eval read stale local");
	mu_assert_null(rz_il_abs_state_get_global(st, "r9"), "local did not leak across effects");
	rz_il_op_effect_free(set_loc);
	rz_il_op_effect_free(read_loc);

	rz_il_abs_state_free(st);
	mu_end;
}

static bool kb4_contains(const RzILAbsVal *v, ut64 concrete) {
	if (v->kind == RZ_IL_ABS_TOP) {
		return true;
	}
	if (v->kind != RZ_IL_ABS_KNOWN_BITS || v->width != 4) {
		return false;
	}
	ut64 c = concrete & 0xfULL;
	return ((c & v->data.bits.ones) == v->data.bits.ones) &&
		(((~c) & v->data.bits.zeros) == v->data.bits.zeros);
}

static st64 sext4(ut64 v) {
	v &= 0xfULL;
	return (v & 0x8ULL) ? (st64)(v | ~0xfULL) : (st64)v;
}

bool test_known_bits_4bit_exhaustive_soundness(void) {
	/* Enumerate all 3^4 = 81 valid 4-bit known-bits abstract values */
	ut64 zeros[81];
	ut64 ones[81];
	ut8 members[81][16];
	size_t counts[81];

	for (size_t idx = 0; idx < 81; idx++) {
		size_t t = idx;
		ut64 z = 0, o = 0;
		for (ut32 b = 0; b < 4; b++) {
			size_t tr = t % 3;
			t /= 3;
			if (tr == 0) {
				z |= 1ULL << b;
			} else if (tr == 1) {
				o |= 1ULL << b;
			}
		}
		zeros[idx] = z;
		ones[idx] = o;
		size_t n = 0;
		for (ut64 c = 0; c < 16; c++) {
			if ((c & o) == o && ((~c) & z) == z) {
				members[idx][n++] = (ut8)c;
			}
		}
		counts[idx] = n;
	}

	/* Unary NEG over all 81 values */
	for (size_t i = 0; i < 81; i++) {
		RzILAbsVal a;
		rz_il_abs_val_init_known_bits(&a, 4, zeros[i], ones[i]);
		rz_il_abs_val_eval_unop(RZ_IL_OP_NEG, &a);
		for (size_t xi = 0; xi < counts[i]; xi++) {
			ut64 neg = (0ULL - (ut64)members[i][xi]) & 0xfULL;
			mu_assert_true(kb4_contains(&a, neg), "NEG exhaustive 4-bit sound");
		}
	}

	RzILAbsVal fills[3];
	rz_il_abs_val_init_const_bool(&fills[0], false);
	rz_il_abs_val_init_const_bool(&fills[1], true);
	rz_il_abs_val_init_bool(&fills[2], true, true);

	/* All 81 * 81 = 6,561 pairs across ADD, SUB, MUL, LOGAND, LOGOR, LOGXOR, EQ, ULE, SLE, SHIFTL, SHIFTR, JOIN */
	for (size_t i = 0; i < 81; i++) {
		RzILAbsVal va;
		rz_il_abs_val_init_known_bits(&va, 4, zeros[i], ones[i]);
		for (size_t j = 0; j < 81; j++) {
			RzILAbsVal vb;
			rz_il_abs_val_init_known_bits(&vb, 4, zeros[j], ones[j]);

			RzILAbsVal r_add = va, r_sub = va, r_mul = va;
			RzILAbsVal r_and = va, r_or = va, r_xor = va;
			RzILAbsVal r_eq = va, r_ule = va, r_sle = va, r_join = va;
			rz_il_abs_val_eval_binop(RZ_IL_OP_ADD, &r_add, &vb);
			rz_il_abs_val_eval_binop(RZ_IL_OP_SUB, &r_sub, &vb);
			rz_il_abs_val_eval_binop(RZ_IL_OP_MUL, &r_mul, &vb);
			rz_il_abs_val_eval_binop(RZ_IL_OP_LOGAND, &r_and, &vb);
			rz_il_abs_val_eval_binop(RZ_IL_OP_LOGOR, &r_or, &vb);
			rz_il_abs_val_eval_binop(RZ_IL_OP_LOGXOR, &r_xor, &vb);
			rz_il_abs_val_eval_binop(RZ_IL_OP_EQ, &r_eq, &vb);
			rz_il_abs_val_eval_binop(RZ_IL_OP_ULE, &r_ule, &vb);
			rz_il_abs_val_eval_binop(RZ_IL_OP_SLE, &r_sle, &vb);
			rz_il_abs_val_join(&r_join, &vb);

			RzILAbsVal r_shl[3], r_shr[3];
			for (size_t fi = 0; fi < 3; fi++) {
				r_shl[fi] = va;
				r_shr[fi] = va;
				rz_il_abs_val_eval_shift(false, &r_shl[fi], &vb, &fills[fi]);
				rz_il_abs_val_eval_shift(true, &r_shr[fi], &vb, &fills[fi]);
			}

			for (size_t xi = 0; xi < counts[i]; xi++) {
				ut64 x = members[i][xi];
				mu_assert_true(kb4_contains(&r_join, x), "JOIN contains lhs");
				for (size_t yi = 0; yi < counts[j]; yi++) {
					ut64 y = members[j][yi];
					mu_assert_true(kb4_contains(&r_join, y), "JOIN contains rhs");
					mu_assert_true(kb4_contains(&r_add, (x + y) & 0xfULL), "ADD 4-bit sound");
					mu_assert_true(kb4_contains(&r_sub, (x - y) & 0xfULL), "SUB 4-bit sound");
					mu_assert_true(kb4_contains(&r_mul, (x * y) & 0xfULL), "MUL 4-bit sound");
					mu_assert_true(kb4_contains(&r_and, (x & y) & 0xfULL), "LOGAND 4-bit sound");
					mu_assert_true(kb4_contains(&r_or, (x | y) & 0xfULL), "LOGOR 4-bit sound");
					mu_assert_true(kb4_contains(&r_xor, (x ^ y) & 0xfULL), "LOGXOR 4-bit sound");
					mu_assert_true(rz_il_abs_val_may_be_bool(&r_eq, x == y), "EQ 4-bit sound");
					mu_assert_true(rz_il_abs_val_may_be_bool(&r_ule, x <= y), "ULE 4-bit sound");
					mu_assert_true(rz_il_abs_val_may_be_bool(&r_sle, sext4(x) <= sext4(y)), "SLE 4-bit sound");

					for (size_t fi = 0; fi < 3; fi++) {
						for (int fb = 0; fb <= 1; fb++) {
							if ((fi == 0 && fb == 1) || (fi == 1 && fb == 0)) {
								continue;
							}
							ut64 sl, sr;
							if (y >= 4) {
								sl = fb ? 0xfULL : 0ULL;
								sr = fb ? 0xfULL : 0ULL;
							} else if (y == 0) {
								sl = x;
								sr = x;
							} else {
								ut64 vac_l = (1ULL << y) - 1ULL;
								ut64 vac_r = 0xfULL & ~((1ULL << (4 - y)) - 1ULL);
								sl = ((x << y) | (fb ? vac_l : 0ULL)) & 0xfULL;
								sr = ((x >> y) | (fb ? vac_r : 0ULL)) & 0xfULL;
							}
							mu_assert_true(kb4_contains(&r_shl[fi], sl), "SHIFTL 4-bit sound");
							mu_assert_true(kb4_contains(&r_shr[fi], sr), "SHIFTR 4-bit sound");
						}
					}
				}
			}
		}
	}
	mu_end;
}

static RzILOpEffect *build_seq_nop_tree(ut32 depth) {
	if (depth == 0) {
		return rz_il_op_new_nop();
	}
	return rz_il_op_new_seq(build_seq_nop_tree(depth - 1), build_seq_nop_tree(depth - 1));
}

static RzILOpEffect *build_deep_seq_to_jmp(ut32 depth, ut64 target) {
	if (depth == 0) {
		return rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(64, target));
	}
	return rz_il_op_new_seq(rz_il_op_new_nop(), build_deep_seq_to_jmp(depth - 1, target));
}

static RzILOpPure *build_deep_lognot(ut32 depth) {
	if (depth == 0) {
		return rz_il_op_new_bitv_from_ut64(64, 0x1234);
	}
	return rz_il_op_new_log_not(build_deep_lognot(depth - 1));
}

bool test_p0_regressions(void) {
	ut64 c = 0;

	/* P0 #1: Mismatched-width join must NOT preserve narrower width */
	RzILAbsVal v32, t64, f0;
	rz_il_abs_val_init_const(&v32, 32, 0);
	rz_il_abs_val_init_top(&t64, 64);
	mu_assert_true(rz_il_abs_val_join(&v32, &t64), "CONST(32,0) join TOP(64) changes");
	mu_assert_true(rz_il_abs_val_is_top(&v32) && v32.width == 0,
		"CONST(32,0) join TOP(64) degrades to TOP(0)");
	rz_il_abs_val_init_const_bool(&f0, false);
	rz_il_abs_val_eval_cast(64, &f0, &v32);
	mu_assert_true(rz_il_abs_val_is_top(&v32) && v32.width == 64,
		"eval_cast(64) of TOP(0) must NOT prove upper 32 bits zero");

	/* is_top(a) with mismatched width or BOOL vs non-BOOL */
	RzILAbsVal t32, c64;
	rz_il_abs_val_init_top(&t32, 32);
	rz_il_abs_val_init_const(&c64, 64, 0);
	mu_assert_true(rz_il_abs_val_join(&t32, &c64), "TOP(32) join CONST(64,0) changes to TOP(0)");
	mu_assert_true(rz_il_abs_val_is_top(&t32) && t32.width == 0, "TOP(32) degraded to TOP(0)");
	mu_assert_false(rz_il_abs_val_join(&t32, &c64), "TOP(0) join CONST(64,0) is fixed point");

	RzILAbsVal btop, c1;
	rz_il_abs_val_init_bool(&btop, true, true);
	rz_il_abs_val_init_const(&c1, 1, 0);
	mu_assert_true(rz_il_abs_val_join(&btop, &c1), "BOOL(top) join CONST(1,0) changes to TOP(0)");
	mu_assert_true(btop.kind == RZ_IL_ABS_TOP && btop.width == 0, "BOOL(top) degraded to TOP(0)");

	rz_il_abs_val_init_bool(&btop, true, true);
	rz_il_abs_val_init_const(&c1, 1, 0);
	mu_assert_true(rz_il_abs_val_join(&c1, &btop), "CONST(1,0) join BOOL(top) changes to TOP(0)");
	mu_assert_true(c1.kind == RZ_IL_ABS_TOP && c1.width == 0, "CONST(1,0) degraded to TOP(0)");

	RzILAbsVal sp32, sp64;
	rz_il_abs_val_init_stack_off(&sp32, 32, 0);
	rz_il_abs_val_init_stack_off(&sp64, 64, 0);
	mu_assert_true(rz_il_abs_val_join(&sp32, &sp64), "mismatched STACK_OFF width changes");
	mu_assert_true(sp32.kind == RZ_IL_ABS_TOP && sp32.width == 0, "mismatched STACK_OFF -> TOP(0)");

	/* P0 #2: 32-bit stack-slot wraparound (SP_0 + 0x7ffffffc and SP_0 - 0x80000000) */
	RzILAbsState *st32 = rz_il_abs_state_new(32, false);
	mu_assert_notnull(st32, "st32");
	mu_assert_true(rz_il_abs_state_seed_sp(st32, "esp", 32), "seed esp");

	RzILOpEffect *w_wrap = rz_il_op_new_storew(0,
		rz_il_op_new_add(rz_il_op_new_var("esp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(32, 0x7ffffffcULL)),
		rz_il_op_new_bitv_from_ut64(64, 0x1122334455667788ULL));
	mu_assert_true(rz_il_abs_state_eval_effect(st32, w_wrap, NULL), "store wrap 8 bytes");
	rz_il_op_effect_free(w_wrap);

	RzILOpPure *ld_neg = rz_il_op_new_loadw(0,
		rz_il_op_new_sub(rz_il_op_new_var("esp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(32, 0x80000000ULL)),
		32);
	RzILAbsVal out;
	rz_il_abs_state_eval_pure(st32, ld_neg, &out);
	mu_assert_true(rz_il_abs_val_is_const_u64(&out, &c) && c == 0x11223344ULL,
		"32-bit wrapped upper dword readable at SP_0 - 0x80000000");
	rz_il_abs_val_fini(&out);

	/* Overwrite wrapped half at SP_0 - 0x80000000 and verify reload at SP_0 + 0x7ffffffc */
	RzILOpEffect *w_neg = rz_il_op_new_storew(0,
		rz_il_op_new_sub(rz_il_op_new_var("esp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(32, 0x80000000ULL)),
		rz_il_op_new_bitv_from_ut64(32, 0xaabbccddULL));
	mu_assert_true(rz_il_abs_state_eval_effect(st32, w_neg, NULL), "overwrite wrapped dword");
	rz_il_op_effect_free(w_neg);

	RzILOpPure *ld_wrap = rz_il_op_new_loadw(0,
		rz_il_op_new_add(rz_il_op_new_var("esp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(32, 0x7ffffffcULL)),
		64);
	rz_il_abs_state_eval_pure(st32, ld_wrap, &out);
	mu_assert_true(rz_il_abs_val_is_const_u64(&out, &c) && c == 0xaabbccdd55667788ULL,
		"32-bit wrapped qword reflects overwrite at SP_0 - 0x80000000");
	rz_il_abs_val_fini(&out);

	/* Store TOP(64) across wrap boundary -> erases SP_0 - 0x80000000 (no stale bytes) */
	RzILOpEffect *w_top_wrap = rz_il_op_new_storew(0,
		rz_il_op_new_add(rz_il_op_new_var("esp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(32, 0x7ffffffcULL)),
		rz_il_op_new_unsigned(64, rz_il_op_new_var("unk64", RZ_IL_VAR_KIND_GLOBAL)));
	mu_assert_true(rz_il_abs_state_eval_effect(st32, w_top_wrap, NULL), "store TOP wrap");
	rz_il_abs_state_eval_pure(st32, ld_neg, &out);
	mu_assert_true(rz_il_abs_val_is_top(&out), "wrap erase cleared SP_0 - 0x80000000");
	rz_il_abs_val_fini(&out);

	/* StackPtrSlot overlap across 32-bit wrap boundary */
	RzILOpEffect *w_ptr_neg = rz_il_op_new_storew(0,
		rz_il_op_new_sub(rz_il_op_new_var("esp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(32, 0x80000000ULL)),
		rz_il_op_new_var("esp", RZ_IL_VAR_KIND_GLOBAL));
	mu_assert_true(rz_il_abs_state_eval_effect(st32, w_ptr_neg, NULL), "store ptr at -0x80000000");
	mu_assert_true(rz_il_abs_state_eval_effect(st32, w_top_wrap, NULL), "wrap overwrite kills ptr");
	rz_il_abs_state_eval_pure(st32, ld_neg, &out);
	mu_assert_true(rz_il_abs_val_is_top(&out), "wrapped store erased overlapping StackPtrSlot");
	rz_il_abs_val_fini(&out);

	rz_il_op_effect_free(w_ptr_neg);
	rz_il_op_effect_free(w_top_wrap);
	rz_il_op_pure_free(ld_neg);
	rz_il_op_pure_free(ld_wrap);
	rz_il_abs_state_free(st32);

	/* P0 #3: Concrete-address STORE / STOREW to mem 0 must invalidate stack slots */
	RzILAbsState *st = rz_il_abs_state_new(64, false);
	mu_assert_notnull(st, "st");
	rz_il_abs_state_seed_sp(st, "rsp", 64);
	RzILOpEffect *st_sp = rz_il_op_new_storew(0,
		rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_bitv_from_ut64(64, 0xdeadbeefcafebabeULL));
	RzILOpPure *ld_sp = rz_il_op_new_loadw(0, rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL), 64);
	RzILOpEffect *st_const_w = rz_il_op_new_storew(0,
		rz_il_op_new_bitv_from_ut64(64, 0x7fff0000ULL),
		rz_il_op_new_bitv_from_ut64(64, 0x1234ULL));
	RzILOpEffect *st_const_b = rz_il_op_new_store(0,
		rz_il_op_new_bitv_from_ut64(64, 0x7fff0008ULL),
		rz_il_op_new_bitv_from_ut64(8, 0x55));

	mu_assert_true(rz_il_abs_state_eval_effect(st, st_sp, NULL), "store rsp slot");
	mu_assert_true(rz_il_abs_state_eval_effect(st, st_const_w, NULL), "concrete STOREW");
	rz_il_abs_state_eval_pure(st, ld_sp, &out);
	mu_assert_true(rz_il_abs_val_is_top(&out), "concrete STOREW invalidated stack");
	rz_il_abs_val_fini(&out);

	mu_assert_true(rz_il_abs_state_eval_effect(st, st_sp, NULL), "re-store rsp slot");
	mu_assert_true(rz_il_abs_state_eval_effect(st, st_const_b, NULL), "concrete STORE");
	rz_il_abs_state_eval_pure(st, ld_sp, &out);
	mu_assert_true(rz_il_abs_val_is_top(&out), "concrete STORE invalidated stack");
	rz_il_abs_val_fini(&out);

	rz_il_op_effect_free(st_sp);
	rz_il_op_effect_free(st_const_w);
	rz_il_op_effect_free(st_const_b);
	rz_il_op_pure_free(ld_sp);

	/* P0 #4: SEQ / BLK budget exhaustion havocs second effect & clears jmp_is_const */
	RzILAbsVal iv;
	rz_il_abs_val_init_const(&iv, 64, 0x1111ULL);
	rz_il_abs_state_set_global(st, "r1", &iv);
	rz_il_abs_val_init_const(&iv, 64, 0x2222ULL);
	rz_il_abs_state_set_global(st, "r2", &iv);

	/* seq_tree(12) has 8191 nodes (> 4096) at depth 12 (<< 64) */
	RzILOpEffect *seq_exhaust = rz_il_op_new_seq(
		rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(64, 0x401000ULL)),
		rz_il_op_new_seq(
			build_seq_nop_tree(12),
			rz_il_op_new_set("r2", false, rz_il_op_new_bitv_from_ut64(64, 0x9999ULL))));
	RzILAbsStepResult step = { 0 };
	mu_assert_false(rz_il_abs_state_eval_effect(st, seq_exhaust, &step), "SEQ budget exhaust returns false");
	mu_assert_true(step.unmodeled, "SEQ budget exhaust sets unmodeled");
	mu_assert_true(step.has_jmp, "SEQ preserves has_jmp");
	mu_assert_false(step.jmp_is_const, "SEQ budget exhaust clears jmp_is_const");
	mu_assert_null(rz_il_abs_state_get_global(st, "r2"), "SEQ budget exhaust havocs seq.y target r2");
	const RzILAbsVal *r1 = rz_il_abs_state_get_global(st, "r1");
	mu_assert_notnull(r1, "untouched r1 preserved");
	mu_assert_true(rz_il_abs_val_is_const_u64(r1, &c) && c == 0x1111ULL, "r1 value intact");
	rz_il_op_effect_free(seq_exhaust);

	/* BLK data_eff budget exhaustion havocs ctrl_eff & detects JMP in ctrl_eff */
	rz_il_abs_val_init_const(&iv, 64, 0x3333ULL);
	rz_il_abs_state_set_global(st, "r2", &iv);
	RzILOpEffect *blk_exhaust = rz_il_op_new_blk("blk_ex",
		build_seq_nop_tree(12),
		rz_il_op_new_seq(
			rz_il_op_new_set("r2", false, rz_il_op_new_bitv_from_ut64(64, 0x8888ULL)),
			rz_il_op_new_jmp(rz_il_op_new_bitv_from_ut64(64, 0x402000ULL))));
	memset(&step, 0, sizeof(step));
	mu_assert_false(rz_il_abs_state_eval_effect(st, blk_exhaust, &step), "BLK budget exhaust returns false");
	mu_assert_true(step.unmodeled, "BLK sets unmodeled");
	mu_assert_true(step.has_jmp, "BLK detects JMP in truncated ctrl_eff");
	mu_assert_false(step.jmp_is_const, "BLK clears jmp_is_const");
	mu_assert_null(rz_il_abs_state_get_global(st, "r2"), "BLK havocs ctrl_eff target r2");
	rz_il_op_effect_free(blk_exhaust);

	/* Deep JMP chain exceeding RZ_IL_ABS_MAX_DEPTH conservatively sets has_jmp=true */
	RzILOpEffect *deep_jmp = rz_il_op_new_seq(
		build_seq_nop_tree(12),
		build_deep_seq_to_jmp(70, 0x405000ULL));
	memset(&step, 0, sizeof(step));
	mu_assert_false(rz_il_abs_state_eval_effect(st, deep_jmp, &step), "deep JMP seq exhausts");
	mu_assert_true(step.has_jmp, "depth-truncated effect_contains_jmp conservatively sets has_jmp");
	mu_assert_false(step.jmp_is_const, "depth-truncated jmp_is_const is false");
	rz_il_op_effect_free(deep_jmp);

	/* P0 #5 & P1 #3: Wide 128 -> 70 narrowing cast of (1 << 70) with unknown fill -> IS_ZERO == true */
	RzBitVector *bv128 = rz_bv_new(128);
	mu_assert_notnull(bv128, "bv128");
	rz_bv_set(bv128, 70, true);
	RzILAbsVal w70, unk_fill;
	mu_assert_true(rz_il_abs_val_init_bv(&w70, bv128), "init 1<<70");
	rz_il_abs_val_init_bool(&unk_fill, true, true);
	rz_il_abs_val_eval_cast(70, &unk_fill, &w70);
	mu_assert_eq(w70.kind, RZ_IL_ABS_KNOWN_BITS, "narrowing ignores unknown fill");
	mu_assert_eq(w70.width, 70, "narrowed width 70");
	RzBitVector check70 = { 0 };
	mu_assert_true(rz_bv_init(&check70, 70), "init check70");
	mu_assert_true(rz_il_abs_val_to_bv(&w70, &check70), "narrowed value is concrete");
	mu_assert_true(rz_bv_is_zero_vector(&check70), "narrowed 1<<70 to 70 bits has zero dirty high bits");
	rz_bv_fini(&check70);
	rz_il_abs_val_eval_unop(RZ_IL_OP_IS_ZERO, &w70);
	mu_assert_true(rz_il_abs_val_may_be_bool(&w70, true), "IS_ZERO(cast70(1<<70)) is true");
	mu_assert_false(rz_il_abs_val_may_be_bool(&w70, false), "IS_ZERO(cast70(1<<70)) is never false");
	rz_il_abs_val_fini(&w70);
	rz_bv_free(bv128);

	rz_il_abs_state_free(st);
	mu_end;
}

bool test_p1_p2_enhancements(void) {
	ut64 c = 0;
	RzILAbsState *st = rz_il_abs_state_new(64, false);
	mu_assert_notnull(st, "st");
	rz_il_abs_state_seed_sp(st, "rsp", 64);

	/* P1 #1: rz_il_op_pure_struct_eq rejects different-name VARs with forced identical hash */
	RzILOpPure *va = rz_il_op_new_var("rax", RZ_IL_VAR_KIND_GLOBAL);
	RzILOpPure *vb = rz_il_op_new_var("rbx", RZ_IL_VAR_KIND_GLOBAL);
	vb->op.var.hash = va->op.var.hash;
	mu_assert_false(rz_il_op_pure_struct_eq(va, vb, 4), "different VAR names with same hash != eq");
	mu_assert_true(rz_il_op_pure_struct_eq(va, va, 4), "same VAR ptr == eq");
	mu_assert_false(rz_il_op_pure_struct_eq(NULL, NULL, 4), "NULL != eq");

	RzILOpPure *xored = rz_il_op_new_log_xor(
		rz_il_op_new_unsigned(64, va),
		rz_il_op_new_unsigned(64, vb));
	RzILAbsVal out;
	rz_il_abs_state_eval_pure(st, xored, &out);
	mu_assert_true(rz_il_abs_val_is_top(&out), "colliding-hash distinct VARs must NOT fold x^y to 0");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(xored);

	/* BITV with NULL value does not crash */
	RzILOpPure fake_bv1 = { .code = RZ_IL_OP_BITV, .op = { .bitv = { .value = NULL } } };
	RzILOpPure fake_bv2 = { .code = RZ_IL_OP_BITV, .op = { .bitv = { .value = NULL } } };
	mu_assert_false(rz_il_op_pure_struct_eq(&fake_bv1, &fake_bv2, 4), "NULL bitv.value returns false");

	/* P1 #2: 16-byte SIMD stack store erases only [0..15], preserving [-8..-1] and [16..23] */
	RzILOpEffect *init_slots = rz_il_op_new_seqn(4,
		rz_il_op_new_storew(0,
			rz_il_op_new_sub(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 8)),
			rz_il_op_new_bitv_from_ut64(64, 0x1111111111111111ULL)),
		rz_il_op_new_storew(0,
			rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(64, 0x2222222222222222ULL)),
		rz_il_op_new_storew(0,
			rz_il_op_new_add(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 8)),
			rz_il_op_new_bitv_from_ut64(64, 0x3333333333333333ULL)),
		rz_il_op_new_storew(0,
			rz_il_op_new_add(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 16)),
			rz_il_op_new_bitv_from_ut64(64, 0x4444444444444444ULL)));
	mu_assert_true(rz_il_abs_state_eval_effect(st, init_slots, NULL), "init 4 stack slots");
	rz_il_op_effect_free(init_slots);

	RzILOpEffect *simd_store = rz_il_op_new_storew(0,
		rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_bitv(rz_bv_new_from_ut64(128, 0xdeadULL)));
	mu_assert_true(rz_il_abs_state_eval_effect(st, simd_store, NULL), "16-byte SIMD store");
	rz_il_op_effect_free(simd_store);

	RzILOpPure *ld_m8 = rz_il_op_new_loadw(0,
		rz_il_op_new_sub(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(64, 8)),
		64);
	RzILOpPure *ld_0 = rz_il_op_new_loadw(0, rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL), 64);
	RzILOpPure *ld_8 = rz_il_op_new_loadw(0,
		rz_il_op_new_add(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(64, 8)),
		64);
	RzILOpPure *ld_16 = rz_il_op_new_loadw(0,
		rz_il_op_new_add(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(64, 16)),
		64);

	rz_il_abs_state_eval_pure(st, ld_m8, &out);
	mu_assert_true(rz_il_abs_val_is_const_u64(&out, &c) && c == 0x1111111111111111ULL,
		"SIMD store preserved [rsp-8]");
	rz_il_abs_val_fini(&out);
	rz_il_abs_state_eval_pure(st, ld_0, &out);
	mu_assert_true(rz_il_abs_val_is_top(&out), "SIMD store erased [rsp+0]");
	rz_il_abs_val_fini(&out);
	rz_il_abs_state_eval_pure(st, ld_8, &out);
	mu_assert_true(rz_il_abs_val_is_top(&out), "SIMD store erased [rsp+8]");
	rz_il_abs_val_fini(&out);
	rz_il_abs_state_eval_pure(st, ld_16, &out);
	mu_assert_true(rz_il_abs_val_is_const_u64(&out, &c) && c == 0x4444444444444444ULL,
		"SIMD store preserved [rsp+16]");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(ld_m8);
	rz_il_op_pure_free(ld_0);
	rz_il_op_pure_free(ld_8);
	rz_il_op_pure_free(ld_16);

	/* P1 #4: Wide SDIV/SMOD, partial wide KNOWN_BITS, and w > 64 same-expr identities */
	RzBitVector *neg10 = rz_bv_new_from_st64(128, -10);
	RzBitVector *pos3 = rz_bv_new_from_st64(128, 3);
	RzBitVector *exp_sdiv = rz_bv_new_from_st64(128, -3);
	RzBitVector *exp_smod = rz_bv_new_from_st64(128, -1);
	RzILAbsVal wa, wb;
	mu_assert_true(rz_il_abs_val_init_bv(&wa, neg10), "init -10 (128)");
	mu_assert_true(rz_il_abs_val_init_bv(&wb, pos3), "init 3 (128)");
	rz_il_abs_val_eval_binop(RZ_IL_OP_SDIV, &wa, &wb);
	RzBitVector got128 = { 0 };
	mu_assert_true(rz_bv_init(&got128, 128), "init got128");
	mu_assert_true(rz_il_abs_val_to_bv(&wa, &got128) && rz_bv_eq(&got128, exp_sdiv),
		"wide 128-bit SDIV (-10/3 == -3)");
	rz_il_abs_val_fini(&wa);

	mu_assert_true(rz_il_abs_val_init_bv(&wa, neg10), "re-init -10 (128)");
	rz_il_abs_val_eval_binop(RZ_IL_OP_SMOD, &wa, &wb);
	mu_assert_true(rz_il_abs_val_to_bv(&wa, &got128) && rz_bv_eq(&got128, exp_smod),
		"wide 128-bit SMOD (-10%3 == -1)");
	rz_il_abs_val_fini(&wa);
	rz_il_abs_val_fini(&wb);
	rz_bv_free(neg10);
	rz_bv_free(pos3);
	rz_bv_free(exp_sdiv);
	rz_bv_free(exp_smod);

	/* Partial wide 128-bit KNOWN_BITS: bit 70=1, bit 0=1, bit 1=unknown, bit 127=0 */
	RzBitVector *p1 = rz_bv_new_from_ut64(128, 0x1);
	RzBitVector *p2 = rz_bv_new_from_ut64(128, 0x3);
	rz_bv_set(p1, 70, true);
	rz_bv_set(p2, 70, true);
	RzILAbsVal pw, pw2, tmpw;
	mu_assert_true(rz_il_abs_val_init_bv(&pw, p1), "p1");
	mu_assert_true(rz_il_abs_val_init_bv(&pw2, p2), "p2");
	mu_assert_true(rz_il_abs_val_join(&pw, &pw2), "partial wide join");
	rz_il_abs_val_fini(&pw2);
	rz_bv_free(p1);
	rz_bv_free(p2);

	/* Partial wide IS_ZERO / LSB / MSB / LOGNOT */
	rz_il_abs_val_copy(&tmpw, &pw);
	rz_il_abs_val_eval_unop(RZ_IL_OP_IS_ZERO, &tmpw);
	mu_assert_false(rz_il_abs_val_may_be_bool(&tmpw, true), "partial wide IS_ZERO is false");
	rz_il_abs_val_fini(&tmpw);

	rz_il_abs_val_copy(&tmpw, &pw);
	rz_il_abs_val_eval_unop(RZ_IL_OP_LSB, &tmpw);
	mu_assert_true(rz_il_abs_val_may_be_bool(&tmpw, true) && !rz_il_abs_val_may_be_bool(&tmpw, false),
		"partial wide LSB is true");
	rz_il_abs_val_fini(&tmpw);

	rz_il_abs_val_copy(&tmpw, &pw);
	rz_il_abs_val_eval_unop(RZ_IL_OP_MSB, &tmpw);
	mu_assert_false(rz_il_abs_val_may_be_bool(&tmpw, true), "partial wide MSB is false");
	rz_il_abs_val_fini(&tmpw);

	rz_il_abs_val_copy(&tmpw, &pw);
	rz_il_abs_val_eval_unop(RZ_IL_OP_LOGNOT, &tmpw);
	mu_assert_eq(tmpw.kind, RZ_IL_ABS_KNOWN_BITS, "partial wide LOGNOT stays KNOWN_BITS");
	mu_assert_true(rz_bv_get(tmpw.data.bits.bv_zeros, 70), "LOGNOT bit 70 now known 0");
	mu_assert_true(rz_bv_get(tmpw.data.bits.bv_ones, 127), "LOGNOT bit 127 now known 1");

	/* Partial wide EQ (pw vs ~pw conflicts at bit 70 -> proven false) */
	RzILAbsVal eqw;
	rz_il_abs_val_copy(&eqw, &pw);
	rz_il_abs_val_eval_binop(RZ_IL_OP_EQ, &eqw, &tmpw);
	mu_assert_false(rz_il_abs_val_may_be_bool(&eqw, true), "partial wide EQ conflict -> false");
	rz_il_abs_val_fini(&eqw);

	/* Partial wide LOGAND / LOGOR / LOGXOR */
	RzILAbsVal opw;
	rz_il_abs_val_copy(&opw, &pw);
	rz_il_abs_val_eval_binop(RZ_IL_OP_LOGAND, &opw, &tmpw);
	mu_assert_true(rz_bv_get(opw.data.bits.bv_zeros, 70), "partial wide AND bit 70 known 0");
	rz_il_abs_val_fini(&opw);

	rz_il_abs_val_copy(&opw, &pw);
	rz_il_abs_val_eval_binop(RZ_IL_OP_LOGOR, &opw, &tmpw);
	mu_assert_true(rz_bv_get(opw.data.bits.bv_ones, 70), "partial wide OR bit 70 known 1");
	rz_il_abs_val_fini(&opw);

	rz_il_abs_val_copy(&opw, &pw);
	rz_il_abs_val_eval_binop(RZ_IL_OP_LOGXOR, &opw, &pw);
	mu_assert_true(rz_bv_get(opw.data.bits.bv_zeros, 70), "partial wide XOR bit 70 known 0");
	mu_assert_false(rz_bv_get(opw.data.bits.bv_zeros, 1) || rz_bv_get(opw.data.bits.bv_ones, 1),
		"partial wide XOR unknown bit stays unknown");
	rz_il_abs_val_fini(&opw);

	/* Partial wide LOGAND with TOP(128) preserves known zeros */
	RzILAbsVal top128;
	rz_il_abs_val_init_top(&top128, 128);
	rz_il_abs_val_eval_binop(RZ_IL_OP_LOGAND, &top128, &pw);
	mu_assert_eq(top128.kind, RZ_IL_ABS_KNOWN_BITS, "TOP(128) & partial preserves known zeros");
	mu_assert_true(rz_bv_get(top128.data.bits.bv_zeros, 127), "bit 127 known 0");
	rz_il_abs_val_fini(&top128);
	rz_il_abs_val_fini(&tmpw);
	rz_il_abs_val_fini(&pw);

	/* Wide (>64) same-expr identities: x^x==0, x-x==0, x&~x==0, x|~x==all-ones */
	RzILOpPure *w_xor = rz_il_op_new_log_xor(
		rz_il_op_new_unsigned(128, rz_il_op_new_var("xmm0", RZ_IL_VAR_KIND_GLOBAL)),
		rz_il_op_new_unsigned(128, rz_il_op_new_var("xmm0", RZ_IL_VAR_KIND_GLOBAL)));
	rz_il_abs_state_eval_pure(st, w_xor, &out);
	mu_assert_true(rz_il_abs_val_to_bv(&out, &got128) && rz_bv_is_zero_vector(&got128),
		"wide 128-bit x^x folds to 0");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(w_xor);

	RzILOpPure *w_sub = rz_il_op_new_sub(
		rz_il_op_new_unsigned(128, rz_il_op_new_var("xmm0", RZ_IL_VAR_KIND_GLOBAL)),
		rz_il_op_new_unsigned(128, rz_il_op_new_var("xmm0", RZ_IL_VAR_KIND_GLOBAL)));
	rz_il_abs_state_eval_pure(st, w_sub, &out);
	mu_assert_true(rz_il_abs_val_to_bv(&out, &got128) && rz_bv_is_zero_vector(&got128),
		"wide 128-bit x-x folds to 0");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(w_sub);

	RzILOpPure *w_andn = rz_il_op_new_log_and(
		rz_il_op_new_unsigned(128, rz_il_op_new_var("xmm0", RZ_IL_VAR_KIND_GLOBAL)),
		rz_il_op_new_log_not(rz_il_op_new_unsigned(128, rz_il_op_new_var("xmm0", RZ_IL_VAR_KIND_GLOBAL))));
	rz_il_abs_state_eval_pure(st, w_andn, &out);
	mu_assert_true(rz_il_abs_val_to_bv(&out, &got128) && rz_bv_is_zero_vector(&got128),
		"wide 128-bit x&~x folds to 0");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(w_andn);

	RzILOpPure *w_orn = rz_il_op_new_log_or(
		rz_il_op_new_unsigned(128, rz_il_op_new_var("xmm0", RZ_IL_VAR_KIND_GLOBAL)),
		rz_il_op_new_log_not(rz_il_op_new_unsigned(128, rz_il_op_new_var("xmm0", RZ_IL_VAR_KIND_GLOBAL))));
	rz_il_abs_state_eval_pure(st, w_orn, &out);
	mu_assert_true(rz_il_abs_val_to_bv(&out, &got128) && rz_bv_is_all_one(&got128),
		"wide 128-bit x|~x folds to all-ones");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(w_orn);
	rz_bv_fini(&got128);

	/* P1 #5: Pure depth exhaustion sets unmodeled; APPEND UT32_MAX overflow stays TOP(0) */
	RzILOpEffect *deep_set = rz_il_op_new_set("r10", false, build_deep_lognot(70));
	RzILAbsStepResult step = { 0 };
	mu_assert_true(rz_il_abs_state_eval_effect(st, deep_set, &step), "eval deep pure set");
	mu_assert_true(step.unmodeled, "pure depth > MAX_DEPTH sets exhausted/unmodeled");
	rz_il_op_effect_free(deep_set);

	RzILAbsVal ovf_lo, ovf_hi;
	rz_il_abs_val_init_top(&ovf_lo, UT32_MAX);
	rz_il_abs_val_init_const(&ovf_hi, 8, 1);
	rz_il_abs_val_eval_binop(RZ_IL_OP_APPEND, &ovf_lo, &ovf_hi);
	mu_assert_true(rz_il_abs_val_is_top(&ovf_lo) && ovf_lo.width == 0,
		"APPEND width UT32_MAX + 8 guarded -> TOP(0)");

	/* P2: Commutative (1 + x) * x and x * (1 + x) consecutive mul identity */
	RzILOpPure *comm1 = rz_il_op_new_eq(
		rz_il_op_new_log_and(
			rz_il_op_new_mul(
				rz_il_op_new_var("rcx", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_add(
					rz_il_op_new_bitv_from_ut64(64, 1),
					rz_il_op_new_var("rcx", RZ_IL_VAR_KIND_GLOBAL))),
			rz_il_op_new_bitv_from_ut64(64, 1)),
		rz_il_op_new_bitv_from_ut64(64, 0));
	rz_il_abs_state_eval_pure(st, comm1, &out);
	mu_assert_true(rz_il_abs_val_may_be_bool(&out, true) && !rz_il_abs_val_may_be_bool(&out, false),
		"x * (1 + x) is always even");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(comm1);

	RzILOpPure *comm2 = rz_il_op_new_eq(
		rz_il_op_new_log_and(
			rz_il_op_new_mul(
				rz_il_op_new_add(
					rz_il_op_new_bitv_from_ut64(64, 1),
					rz_il_op_new_var("rcx", RZ_IL_VAR_KIND_GLOBAL)),
				rz_il_op_new_var("rcx", RZ_IL_VAR_KIND_GLOBAL)),
			rz_il_op_new_bitv_from_ut64(64, 1)),
		rz_il_op_new_bitv_from_ut64(64, 0));
	rz_il_abs_state_eval_pure(st, comm2, &out);
	mu_assert_true(rz_il_abs_val_may_be_bool(&out, true) && !rz_il_abs_val_may_be_bool(&out, false),
		"(1 + x) * x is always even");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(comm2);

	/* P2: Sorted stack_bytes out-of-order stores + O(N+M) join merge */
	RzILAbsState *ja = rz_il_abs_state_new(64, false);
	RzILAbsState *jb = rz_il_abs_state_new(64, false);
	mu_assert_notnull(ja, "ja");
	mu_assert_notnull(jb, "jb");
	rz_il_abs_state_seed_sp(ja, "rsp", 64);
	rz_il_abs_state_seed_sp(jb, "rsp", 64);

	RzILOpEffect *ja_st = rz_il_op_new_seqn(3,
		rz_il_op_new_store(0,
			rz_il_op_new_add(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 24)),
			rz_il_op_new_bitv_from_ut64(8, 0xaa)),
		rz_il_op_new_store(0,
			rz_il_op_new_sub(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 16)),
			rz_il_op_new_bitv_from_ut64(8, 0x10)),
		rz_il_op_new_store(0,
			rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(8, 0x55)));
	RzILOpEffect *jb_st = rz_il_op_new_seqn(3,
		rz_il_op_new_store(0,
			rz_il_op_new_sub(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 16)),
			rz_il_op_new_bitv_from_ut64(8, 0x14)),
		rz_il_op_new_store(0,
			rz_il_op_new_add(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 8)),
			rz_il_op_new_bitv_from_ut64(8, 0x77)),
		rz_il_op_new_store(0,
			rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(8, 0x55)));
	mu_assert_true(rz_il_abs_state_eval_effect(ja, ja_st, NULL), "ja stores");
	mu_assert_true(rz_il_abs_state_eval_effect(jb, jb_st, NULL), "jb stores");
	mu_assert_true(rz_il_abs_state_join(ja, jb), "sorted stack join changes ja");

	RzILOpPure *ld_m16 = rz_il_op_new_load(0,
		rz_il_op_new_sub(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(64, 16)));
	RzILOpPure *ld_sp0 = rz_il_op_new_load(0, rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL));
	RzILOpPure *ld_p24 = rz_il_op_new_load(0,
		rz_il_op_new_add(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(64, 24)));

	rz_il_abs_state_eval_pure(ja, ld_m16, &out);
	mu_assert_eq(out.kind, RZ_IL_ABS_KNOWN_BITS, "joined [rsp-16] keeps common bits");
	mu_assert_eq(out.data.bits.ones, 0x10ULL, "joined [rsp-16] ones");
	mu_assert_eq(out.data.bits.zeros, (~0x14ULL) & 0xffULL, "joined [rsp-16] zeros");
	rz_il_abs_val_fini(&out);

	rz_il_abs_state_eval_pure(ja, ld_sp0, &out);
	mu_assert_true(rz_il_abs_val_is_const_u64(&out, &c) && c == 0x55ULL, "joined [rsp+0] == 0x55");
	rz_il_abs_val_fini(&out);

	rz_il_abs_state_eval_pure(ja, ld_p24, &out);
	mu_assert_true(rz_il_abs_val_is_top(&out), "unmatched [rsp+24] dropped to TOP");
	rz_il_abs_val_fini(&out);

	rz_il_op_effect_free(ja_st);
	rz_il_op_effect_free(jb_st);
	rz_il_op_pure_free(ld_m16);
	rz_il_op_pure_free(ld_sp0);
	rz_il_op_pure_free(ld_p24);
	rz_il_abs_state_free(ja);
	rz_il_abs_state_free(jb);

	rz_il_abs_state_free(st);
	mu_end;
}

bool test_coverage_and_join_edges(void) {
	ut64 c = 0;
	RzILAbsState *st = rz_il_abs_state_new(0, false); /* default pc_width=64 */
	mu_assert_notnull(st, "state default pc_width");
	mu_assert_true(rz_il_abs_state_seed_sp(st, "rsp", 0), "seed sp default width");

	/* rz_il_op_pure_struct_eq across op kinds */
	RzILOpPure *e1 = rz_il_op_new_append(
		rz_il_op_new_bitv_from_ut64(8, 0xaa),
		rz_il_op_new_shiftl(rz_il_op_new_b0(),
			rz_il_op_new_log_not(rz_il_op_new_var("r0", RZ_IL_VAR_KIND_GLOBAL)),
			rz_il_op_new_bitv_from_ut64(8, 1)));
	RzILOpPure *e2 = rz_il_op_new_append(
		rz_il_op_new_bitv_from_ut64(8, 0xaa),
		rz_il_op_new_shiftl(rz_il_op_new_b0(),
			rz_il_op_new_log_not(rz_il_op_new_var("r0", RZ_IL_VAR_KIND_GLOBAL)),
			rz_il_op_new_bitv_from_ut64(8, 1)));
	mu_assert_true(rz_il_op_pure_struct_eq(e1, e2, 6), "struct_eq append+shift+unop+bitv");
	mu_assert_false(rz_il_op_pure_struct_eq(e1, e2, 1), "struct_eq depth limit");
	rz_il_op_pure_free(e1);
	rz_il_op_pure_free(e2);

	RzILOpPure *i1 = rz_il_op_new_ite(
		rz_il_op_new_eq(rz_il_op_new_load(0, rz_il_op_new_var("p", RZ_IL_VAR_KIND_GLOBAL)),
			rz_il_op_new_bitv_from_ut64(8, 1)),
		rz_il_op_new_loadw(0, rz_il_op_new_var("q", RZ_IL_VAR_KIND_GLOBAL), 32),
		rz_il_op_new_bitv_from_ut64(32, 0));
	RzILOpPure *i2 = rz_il_op_new_ite(
		rz_il_op_new_eq(rz_il_op_new_load(0, rz_il_op_new_var("p", RZ_IL_VAR_KIND_GLOBAL)),
			rz_il_op_new_bitv_from_ut64(8, 1)),
		rz_il_op_new_loadw(0, rz_il_op_new_var("q", RZ_IL_VAR_KIND_GLOBAL), 32),
		rz_il_op_new_bitv_from_ut64(32, 0));
	mu_assert_true(rz_il_op_pure_struct_eq(i1, i2, 6), "struct_eq ite+eq+load+loadw");
	rz_il_op_pure_free(i1);
	rz_il_op_pure_free(i2);

	/* eval_pure_rec: SHIFTL, APPEND, XOR(b,b), AND(b,!b), OR(b,!b), nested LET, ITE false */
	RzILAbsVal out;
	RzILOpPure *sh_app = rz_il_op_new_append(
		rz_il_op_new_bitv_from_ut64(8, 0x12),
		rz_il_op_new_shiftl(rz_il_op_new_b0(),
			rz_il_op_new_bitv_from_ut64(8, 0x15),
			rz_il_op_new_bitv_from_ut64(8, 1)));
	rz_il_abs_state_eval_pure(st, sh_app, &out);
	mu_assert_true(rz_il_abs_val_is_const_u64(&out, &c) && c == 0x122aULL, "eval_pure append+shiftl");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(sh_app);

	RzILOpPure *bxor = rz_il_op_new_bool_xor(
		rz_il_op_new_var("f", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_var("f", RZ_IL_VAR_KIND_GLOBAL));
	rz_il_abs_state_eval_pure(st, bxor, &out);
	mu_assert_false(rz_il_abs_val_may_be_bool(&out, true), "b ^ b == false");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(bxor);

	RzILOpPure *band = rz_il_op_new_bool_and(
		rz_il_op_new_bool_inv(rz_il_op_new_var("f", RZ_IL_VAR_KIND_GLOBAL)),
		rz_il_op_new_var("f", RZ_IL_VAR_KIND_GLOBAL));
	rz_il_abs_state_eval_pure(st, band, &out);
	mu_assert_false(rz_il_abs_val_may_be_bool(&out, true), "!b && b == false");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(band);

	RzILOpPure *bor = rz_il_op_new_bool_or(
		rz_il_op_new_var("f", RZ_IL_VAR_KIND_GLOBAL),
		rz_il_op_new_bool_inv(rz_il_op_new_var("f", RZ_IL_VAR_KIND_GLOBAL)));
	rz_il_abs_state_eval_pure(st, bor, &out);
	mu_assert_true(rz_il_abs_val_may_be_bool(&out, true) && !rz_il_abs_val_may_be_bool(&out, false),
		"b || !b == true");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(bor);

	RzILOpPure *nested_let = rz_il_op_new_let("x", rz_il_op_new_bitv_from_ut64(32, 10),
		rz_il_op_new_add(
			rz_il_op_new_let("x", rz_il_op_new_bitv_from_ut64(32, 20),
				rz_il_op_new_ite(rz_il_op_new_b0(),
					rz_il_op_new_bitv_from_ut64(32, 99),
					rz_il_op_new_var("x", RZ_IL_VAR_KIND_LOCAL_PURE))),
			rz_il_op_new_var("x", RZ_IL_VAR_KIND_LOCAL_PURE)));
	rz_il_abs_state_eval_pure(st, nested_let, &out);
	mu_assert_true(rz_il_abs_val_is_const_u64(&out, &c) && c == 30, "nested let restores outer binding");
	rz_il_abs_val_fini(&out);
	rz_il_op_pure_free(nested_let);

	/* STACK_OFF const+SP, SP==SP, CAST(SP), <=64 narrowing & 1-fill cast */
	RzILAbsVal spv, c8, f1;
	rz_il_abs_val_init_const(&c8, 64, 8);
	rz_il_abs_val_init_stack_off(&spv, 64, 16);
	rz_il_abs_val_eval_binop(RZ_IL_OP_ADD, &c8, &spv);
	mu_assert_eq(c8.kind, RZ_IL_ABS_STACK_OFF, "const + SP -> STACK_OFF");
	mu_assert_eq(c8.data.stack_delta, 24, "8 + (SP+16) == SP+24");
	rz_il_abs_val_eval_binop(RZ_IL_OP_EQ, &c8, &spv);
	mu_assert_false(rz_il_abs_val_may_be_bool(&c8, true), "(SP+24) == (SP+16) is false");

	rz_il_abs_val_init_const_bool(&f1, true);
	rz_il_abs_val_eval_cast(64, &f1, &spv);
	mu_assert_eq(spv.kind, RZ_IL_ABS_STACK_OFF, "same-width cast preserves STACK_OFF");
	rz_il_abs_val_eval_cast(32, &f1, &spv);
	mu_assert_true(rz_il_abs_val_is_top(&spv) && spv.width == 32, "narrow cast STACK_OFF -> TOP(32)");

	RzILAbsVal n8;
	rz_il_abs_val_init_const(&n8, 8, 0x05);
	rz_il_abs_val_eval_cast(16, &f1, &n8);
	mu_assert_true(rz_il_abs_val_is_const_u64(&n8, &c) && c == 0xff05ULL, "1-fill cast");
	rz_il_abs_val_eval_cast(4, &f1, &n8);
	mu_assert_true(rz_il_abs_val_is_const_u64(&n8, &c) && c == 0x5ULL, "narrow <=64 cast");

	/* Partial wide EQ without conflict, OR/XOR/EQ with TOP(128) */
	RzBitVector *p1 = rz_bv_new_from_ut64(128, 0x1);
	RzBitVector *p2 = rz_bv_new_from_ut64(128, 0x3);
	RzILAbsVal pw, pw2, top128;
	mu_assert_true(rz_il_abs_val_init_bv(&pw, p1), "pw");
	mu_assert_true(rz_il_abs_val_init_bv(&pw2, p2), "pw2");
	rz_il_abs_val_join(&pw, &pw2);
	rz_il_abs_val_fini(&pw2);
	rz_bv_free(p1);
	rz_bv_free(p2);

	rz_il_abs_val_copy(&pw2, &pw);
	rz_il_abs_val_eval_binop(RZ_IL_OP_EQ, &pw2, &pw);
	mu_assert_true(rz_il_abs_val_may_be_bool(&pw2, true) && rz_il_abs_val_may_be_bool(&pw2, false),
		"partial wide EQ without conflict is unknown");
	rz_il_abs_val_fini(&pw2);

	rz_il_abs_val_init_top(&top128, 128);
	rz_il_abs_val_eval_binop(RZ_IL_OP_LOGOR, &top128, &pw);
	mu_assert_eq(top128.kind, RZ_IL_ABS_KNOWN_BITS, "TOP(128) | partial keeps known ones");
	rz_il_abs_val_fini(&top128);

	rz_il_abs_val_init_top(&top128, 128);
	rz_il_abs_val_eval_binop(RZ_IL_OP_LOGXOR, &top128, &pw);
	mu_assert_true(rz_il_abs_val_is_top(&top128), "TOP(128) ^ partial -> TOP");
	rz_il_abs_val_fini(&top128);

	rz_il_abs_val_init_top(&top128, 128);
	rz_il_abs_val_eval_binop(RZ_IL_OP_EQ, &top128, &pw);
	mu_assert_true(rz_il_abs_val_may_be_bool(&top128, true) && rz_il_abs_val_may_be_bool(&top128, false),
		"TOP(128) == partial -> unknown");
	rz_il_abs_val_fini(&top128);
	rz_il_abs_val_fini(&pw);

	/* State join: dropped global, global joined to TOP, stack byte joined to TOP, stack_ptrs join, clone with stack */
	RzILAbsState *ja = rz_il_abs_state_new(64, false);
	mu_assert_notnull(ja, "ja");
	rz_il_abs_state_seed_sp(ja, "rsp", 64);
	RzILAbsVal v00, vff;
	rz_il_abs_val_init_const(&v00, 8, 0x00);
	rz_il_abs_val_init_const(&vff, 8, 0xff);
	rz_il_abs_state_set_global(ja, "only_a", &v00);
	rz_il_abs_state_set_global(ja, "flip", &v00);

	RzILOpEffect *seed_a = rz_il_op_new_seqn(4,
		rz_il_op_new_store(0,
			rz_il_op_new_sub(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 32)),
			rz_il_op_new_bitv_from_ut64(8, 0x11)),
		rz_il_op_new_store(0, rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(8, 0x00)),
		rz_il_op_new_storew(0,
			rz_il_op_new_add(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 8)),
			rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL)),
		rz_il_op_new_storew(0,
			rz_il_op_new_add(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 16)),
			rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL)));
	mu_assert_true(rz_il_abs_state_eval_effect(ja, seed_a, NULL), "seed_a");
	rz_il_op_effect_free(seed_a);

	RzILAbsState *jb = rz_il_abs_state_clone(ja);
	mu_assert_notnull(jb, "clone with stack bytes and ptrs");
	rz_il_abs_state_set_global(jb, "flip", &vff);
	RzILAbsVal top0;
	rz_il_abs_val_init_top(&top0, 0);
	rz_il_abs_state_set_global(jb, "only_a", &top0);
	RzILOpEffect *mod_b = rz_il_op_new_seqn(3,
		rz_il_op_new_store(0,
			rz_il_op_new_sub(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 32)),
			rz_il_op_new_unsigned(8, rz_il_op_new_var("unk8", RZ_IL_VAR_KIND_GLOBAL))),
		rz_il_op_new_store(0, rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(8, 0xff)),
		rz_il_op_new_storew(0,
			rz_il_op_new_add(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
				rz_il_op_new_bitv_from_ut64(64, 16)),
			rz_il_op_new_bitv_from_ut64(64, 0)));
	mu_assert_true(rz_il_abs_state_eval_effect(jb, mod_b, NULL), "mod_b");
	rz_il_op_effect_free(mod_b);

	mu_assert_true(rz_il_abs_state_join(ja, jb), "join drops only_a, flip, [rsp], [rsp-32], [rsp+16]");
	mu_assert_null(rz_il_abs_state_get_global(ja, "only_a"), "only_a removed");
	mu_assert_null(rz_il_abs_state_get_global(ja, "flip"), "0x00 join 0xff -> TOP removed");

	RzILOpPure *ld_ptr8 = rz_il_op_new_loadw(0,
		rz_il_op_new_add(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(64, 8)),
		64);
	RzILOpPure *ld_ptr16 = rz_il_op_new_loadw(0,
		rz_il_op_new_add(rz_il_op_new_var("rsp", RZ_IL_VAR_KIND_GLOBAL),
			rz_il_op_new_bitv_from_ut64(64, 16)),
		64);
	rz_il_abs_state_eval_pure(ja, ld_ptr8, &out);
	mu_assert_eq(out.kind, RZ_IL_ABS_STACK_OFF, "matching StackPtrSlot [rsp+8] preserved");
	rz_il_abs_val_fini(&out);
	rz_il_abs_state_eval_pure(ja, ld_ptr16, &out);
	mu_assert_true(rz_il_abs_val_is_top(&out), "mismatched StackPtrSlot [rsp+16] dropped");
	rz_il_abs_val_fini(&out);

	rz_il_op_pure_free(ld_ptr8);
	rz_il_op_pure_free(ld_ptr16);
	rz_il_abs_state_free(ja);
	rz_il_abs_state_free(jb);
	rz_il_abs_state_free(st);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_known_bits_basic);
	mu_run_test(test_known_bits_add_sub_soundness);
	mu_run_test(test_known_bits_comparisons_and_shifts);
	mu_run_test(test_known_bits_cast_append_and_wide);
	mu_run_test(test_state_push_add_ret_and_ro_mem);
	mu_run_test(test_state_opaque_predicates_and_branch);
	mu_run_test(test_state_join_and_invalidation);
	mu_run_test(test_extra_ops_and_formatting);
	mu_run_test(test_wide_and_edge_coverage);
	mu_run_test(test_review_regression_fixes);
	mu_run_test(test_known_bits_4bit_exhaustive_soundness);
	mu_run_test(test_p0_regressions);
	mu_run_test(test_p1_p2_enhancements);
	mu_run_test(test_coverage_and_join_edges);
	return tests_passed != tests_run;
}

mu_main(all_tests)
