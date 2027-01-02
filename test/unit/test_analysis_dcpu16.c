// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_io.h>
#include <rz_il/rz_il_validate.h>
#include "minunit.h"

static RzAnalysis *dcpu16_analysis(void) {
	RzAnalysis *a = rz_analysis_new(NULL);
	if (!a || !rz_analysis_use(a, "dcpu16") || !rz_analysis_set_bits(a, 16)) {
		rz_analysis_free(a);
		return NULL;
	}
	return a;
}

static bool test_dcpu16_decode(void) {
	RzAnalysis *a = dcpu16_analysis();
	mu_assert_notnull(a, "DCPU-16 analysis");
	mu_assert_eq(rz_analysis_archinfo(a, RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE), 2, "one word");
	mu_assert_eq(rz_analysis_archinfo(a, RZ_ANALYSIS_ARCHINFO_MAX_OP_SIZE), 6, "three words");
	mu_assert_eq(rz_analysis_archinfo(a, RZ_ANALYSIS_ARCHINFO_BYTE_BITS), 16, "word addressed");

	// Both operands take an extra word. Deliberately start at an odd buffer offset.
	const ut8 bytes[] = { 0, 0x31, 0x7d, 0x34, 0x12, 0x78, 0x56 };
	RzAnalysisOp op;
	for (int len = 1; len < 6; len++) {
		int size = rz_analysis_op(a, &op, 0, bytes + 1, len, RZ_ANALYSIS_OP_MASK_INPUT_SIZE);
		mu_assert_eq(size, len == 1 ? -2 : -6, "length requested");
		mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_ILL, "truncated instruction");
		rz_analysis_op_fini(&op);
	}
	int size = rz_analysis_op(a, &op, 0, bytes + 1, 6, RZ_ANALYSIS_OP_MASK_ALL);
	mu_assert_eq(size, 6, "complete store");
	mu_assert_streq(op.mnemonic, "set [x + 0x1234], 0x5678", "word order");
	mu_assert_eq(op.cycles, 3, "two extra words");
	mu_assert_notnull(op.dst, "store destination");
	mu_assert_notnull(op.dst->regdelta, "index register");
	mu_assert_streq(op.dst->regdelta->name, "x", "index");
	mu_assert_eq(op.dst->mul, 2, "word scale");
	mu_assert_eq(op.dst->delta, 0x2468, "byte displacement");
	mu_assert_notnull(op.src[0], "source");
	mu_assert_eq(op.src[0]->imm, 0x5678, "literal remains unscaled");
	rz_analysis_op_fini(&op);

	const ut8 reserved[] = { 0xf0, 0xff };
	size = rz_analysis_op(a, &op, 0, reserved, sizeof(reserved), RZ_ANALYSIS_OP_MASK_ALL);
	mu_assert_eq(size, -1, "reserved non-basic opcode");
	mu_assert_null(op.il_op, "invalid instruction");
	rz_analysis_op_fini(&op);
	rz_analysis_free(a);
	mu_end;
}

static bool test_dcpu16_skip(void) {
	RzAnalysis *a = dcpu16_analysis();
	mu_assert_notnull(a, "DCPU-16 analysis");
	// IFN A, 1 followed by the header of SET [0x1000], 0x20.
	const ut8 buf[] = { 0x0d, 0x84, 0xe1, 0x7d };
	RzAnalysisOp op;
	int size = rz_analysis_op(a, &op, 0, buf, 2, RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_eq(size, 2, "only IFN is available");
	mu_assert_eq(op.jump, UT64_MAX, "do not guess the skipped length");
	mu_assert_eq(op.fail, 2, "execute the next instruction");
	rz_analysis_op_fini(&op);
	size = rz_analysis_op(a, &op, 0, buf, 3, RZ_ANALYSIS_OP_MASK_INPUT_SIZE);
	mu_assert_eq(size, -4, "need just the following header");
	rz_analysis_op_fini(&op);
	size = rz_analysis_op(a, &op, 0, buf, sizeof(buf), RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_eq(size, 2, "lookahead does not consume the next instruction");
	mu_assert_eq(op.jump, 8, "skip three words");
	mu_assert_eq(op.cond, RZ_TYPE_COND_EQ, "IFN skips on equality");
	mu_assert_eq(op.cycles, 3, "skip cost");
	mu_assert_eq(op.failcycles, 2, "fallthrough cost");
	rz_analysis_op_fini(&op);

	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "IO");
	mu_assert_notnull(rz_io_open(io, "malloc://4", RZ_PERM_RW, 0644), "open IO");
	rz_io_bind(io, rz_analysis_get_io_bind(a));
	mu_assert_true(rz_io_write_at(io, 0, buf, sizeof(buf)), "write code");
	size = rz_analysis_op(a, &op, 0, buf, 2, RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_eq(size, 2, "block ends at IFN");
	mu_assert_eq(op.jump, 8, "look ahead through IO");
	rz_analysis_op_fini(&op);
	size = rz_analysis_op(a, &op, 0x1fffe, buf, sizeof(buf), RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_eq(size, 2, "last word");
	mu_assert_eq(op.fail, 0, "wrap at 64K words");
	mu_assert_eq(op.jump, 2, "skip only the IFN at zero");
	rz_analysis_op_fini(&op);
	rz_analysis_free(a);
	rz_io_free(io);
	mu_end;
}

static bool test_dcpu16_operations(void) {
	static const struct {
		ut32 type;
		int cycles;
	} basic[] = {
		{ RZ_ANALYSIS_OP_TYPE_MOV, 1 },
		{ RZ_ANALYSIS_OP_TYPE_ADD, 2 },
		{ RZ_ANALYSIS_OP_TYPE_SUB, 2 },
		{ RZ_ANALYSIS_OP_TYPE_MUL, 2 },
		{ RZ_ANALYSIS_OP_TYPE_DIV, 3 },
		{ RZ_ANALYSIS_OP_TYPE_MOD, 3 },
		{ RZ_ANALYSIS_OP_TYPE_SHL, 2 },
		{ RZ_ANALYSIS_OP_TYPE_SHR, 2 },
		{ RZ_ANALYSIS_OP_TYPE_AND, 1 },
		{ RZ_ANALYSIS_OP_TYPE_OR, 1 },
		{ RZ_ANALYSIS_OP_TYPE_XOR, 1 },
		{ RZ_ANALYSIS_OP_TYPE_CJMP, 3 },
		{ RZ_ANALYSIS_OP_TYPE_CJMP, 3 },
		{ RZ_ANALYSIS_OP_TYPE_CJMP, 3 },
		{ RZ_ANALYSIS_OP_TYPE_CJMP, 3 },
	};
	RzAnalysis *a = dcpu16_analysis();
	mu_assert_notnull(a, "DCPU-16 analysis");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(basic); i++) {
		ut8 buf[] = { (ut8)(i + 1), 0x04, 0x10, 0x7c }; // A, B followed by JSR next word
		RzAnalysisOp op;
		int size = rz_analysis_op(a, &op, 0, buf, sizeof(buf), RZ_ANALYSIS_OP_MASK_VAL);
		mu_assert_eq(size, 2, "basic operation");
		mu_assert_eq(op.type, basic[i].type, "type");
		mu_assert_eq(op.cycles, basic[i].cycles, "cycles");
		mu_assert_null(op.mnemonic, "disassembly not requested");
		mu_assert_null(op.il_op, "lifting not requested");
		if (op.type == RZ_ANALYSIS_OP_TYPE_CJMP) {
			mu_assert_eq(op.jump, 6, "skip JSR and its literal");
			mu_assert_null(op.dst, "test has no destination");
		}
		rz_analysis_op_fini(&op);
	}
	rz_analysis_free(a);
	mu_end;
}

/** An IF lifted without lookahead still has to skip the full instruction in VM memory. */
static bool test_dcpu16_isolated_if(void) {
	RzAnalysis *a = dcpu16_analysis();
	mu_assert_notnull(a, "DCPU-16 analysis");
	const ut8 ife[] = { 0x0c, 0x84 }; // IFE A, 1
	RzAnalysisOp op;
	int size = rz_analysis_op(a, &op, 0, ife, sizeof(ife), RZ_ANALYSIS_OP_MASK_IL);
	mu_assert_eq(size, 2, "isolated IF");
	mu_assert_eq(op.jump, UT64_MAX, "no static target");
	mu_assert_notnull(op.il_op, "dynamic skip");

	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "IO");
	mu_assert_notnull(rz_io_open(io, "malloc://8", RZ_PERM_RW, 0644), "open IO");
	rz_io_bind(io, rz_analysis_get_io_bind(a));
	RzReg *reg = rz_analysis_get_reg(a);
	RzAnalysisILVM *vm = rz_analysis_il_vm_new(a, reg);
	mu_assert_notnull(vm, "DCPU-16 VM");
	RzILValidateGlobalContext *ctx = rz_il_validate_global_context_new_from_vm(vm->vm);
	mu_assert_notnull(ctx, "validator");
	mu_assert_true(rz_il_validate_effect(op.il_op, ctx, NULL, NULL, NULL), "well-typed IF");

	static const struct {
		ut8 header[2];
		ut64 target;
	} cases[] = {
		{ { 0x01, 0x04 }, 4 }, // SET A, B
		{ { 0x10, 0x7c }, 6 }, // JSR next word
		{ { 0x31, 0x01 }, 6 }, // SET [X + next word], A
		{ { 0xe1, 0x7d }, 8 }, // SET [next word], next word
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		mu_assert_true(rz_io_write_at(io, 2, cases[i].header, 2), "write skipped header");
		mu_assert_true(rz_il_vm_step(vm->vm, op.il_op, 2), "execute IF");
		mu_assert_eq(rz_bv_to_ut64(vm->vm->pc), cases[i].target, "skip target");
	}
	rz_analysis_op_fini(&op);
	rz_il_validate_global_context_free(ctx);
	rz_analysis_il_vm_free(vm);
	rz_analysis_free(a);
	rz_io_free(io);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_dcpu16_decode);
	mu_run_test(test_dcpu16_skip);
	mu_run_test(test_dcpu16_operations);
	mu_run_test(test_dcpu16_isolated_if);
	return tests_passed != tests_run;
}

mu_main(all_tests)
