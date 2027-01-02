// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_endian.h>
#include "minunit.h"

static RzCore *java_core_new(const ut8 *code, size_t len) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	if (!rz_core_arch_configure(core, "java", 32, NULL, NULL, NULL) ||
		!rz_io_open_at(core->io, "malloc://0x1000", RZ_PERM_RWX, 0, 0, NULL) ||
		!rz_io_write_at(core->io, 0, code, len)) {
		rz_core_free(core);
		return NULL;
	}
	rz_config_set_b(core->config, "cfg.bigendian", true);
	return core;
}

static ut32 read_be32_at(RzCore *core, ut64 addr) {
	ut8 raw[4] = { 0 };
	rz_io_nread_at(core->io, addr, raw, sizeof(raw));
	return rz_read_be32(raw);
}

static ut64 read_be64_at(RzCore *core, ut64 addr) {
	ut8 raw[8] = { 0 };
	rz_io_nread_at(core->io, addr, raw, sizeof(raw));
	return rz_read_be64(raw);
}

static ut32 get_reg32(RzCore *core, const char *name) {
	return (ut32)rz_reg_getv(rz_analysis_get_reg(core->analysis), name);
}

static bool step_n(RzCore *core, RzAnalysisILVM *vm, size_t n) {
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	for (size_t i = 0; i < n; i++) {
		RzAnalysisILStepResult res = rz_analysis_il_vm_step(core->analysis, vm, reg, core->cons);
		if (res != RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS) {
			return false;
		}
	}
	return true;
}

bool test_java_il_validate_all_lifted_opcodes(void) {
	// Representative bytecode covering every lifted opcode group
	static const ut8 code[] = {
		0x00, // nop
		0x01, // aconst_null
		0x02,
		0x03,
		0x04,
		0x05,
		0x06,
		0x07,
		0x08, // iconst_m1..5
		0x09,
		0x0a, // lconst_0..1
		0x10,
		0xfe, // bipush -2
		0x11,
		0xff,
		0x9c, // sipush -100
		0x15,
		0x04, // iload 4
		0x16,
		0x05, // lload 5
		0x19,
		0x04, // aload 4
		0x1a,
		0x1b,
		0x1c,
		0x1d, // iload_0..3
		0x1e,
		0x1f,
		0x20,
		0x21, // lload_0..3
		0x2a,
		0x2b,
		0x2c,
		0x2d, // aload_0..3
		0x36,
		0x04, // istore 4
		0x37,
		0x05, // lstore 5
		0x3a,
		0x04, // astore 4
		0x3b,
		0x3c,
		0x3d,
		0x3e, // istore_0..3
		0x3f,
		0x40,
		0x41,
		0x42, // lstore_0..3
		0x4b,
		0x4c,
		0x4d,
		0x4e, // astore_0..3
		0x57,
		0x58,
		0x59,
		0x5a,
		0x5c,
		0x5f, // pop, pop2, dup, dup_x1, dup2, swap
		0x60,
		0x61,
		0x64,
		0x65,
		0x68,
		0x69, // iadd, ladd, isub, lsub, imul, lmul
		0x6c,
		0x6d,
		0x70,
		0x71,
		0x74,
		0x75, // idiv, ldiv, irem, lrem, ineg, lneg
		0x78,
		0x79,
		0x7a,
		0x7b,
		0x7c,
		0x7d, // ishl..lushr
		0x7e,
		0x7f,
		0x80,
		0x81,
		0x82,
		0x83, // iand..lxor
		0x84,
		0x02,
		0xff, // iinc 2 -1
		0x85,
		0x88,
		0x91,
		0x92,
		0x93,
		0x94, // i2l, l2i, i2b, i2c, i2s, lcmp
		0x99,
		0x00,
		0x03, // ifeq +3
		0x9a,
		0x00,
		0x03, // ifne +3
		0x9b,
		0x00,
		0x03, // iflt +3
		0x9c,
		0x00,
		0x03, // ifge +3
		0x9d,
		0x00,
		0x03, // ifgt +3
		0x9e,
		0x00,
		0x03, // ifle +3
		0x9f,
		0x00,
		0x03, // if_icmpeq +3
		0xa0,
		0x00,
		0x03, // if_icmpne +3
		0xa1,
		0x00,
		0x03, // if_icmplt +3
		0xa2,
		0x00,
		0x03, // if_icmpge +3
		0xa3,
		0x00,
		0x03, // if_icmpgt +3
		0xa4,
		0x00,
		0x03, // if_icmple +3
		0xa5,
		0x00,
		0x03, // if_acmpeq +3
		0xa6,
		0x00,
		0x03, // if_acmpne +3
		0xa7,
		0x00,
		0x03, // goto +3
		0xc6,
		0x00,
		0x03, // ifnull +3
		0xc7,
		0x00,
		0x03, // ifnonnull +3
		0xc8,
		0x00,
		0x00,
		0x00,
		0x05, // goto_w +5
	};

	RzCore *core = java_core_new(code, sizeof(code));
	mu_assert_notnull(core, "core setup");
	RzAnalysisILVM *vm = rz_analysis_il_vm_new(core->analysis, rz_analysis_get_reg(core->analysis));
	mu_assert_notnull(vm, "il vm new");
	RzILValidateGlobalContext *ctx = rz_il_validate_global_context_new_from_vm(vm->vm);
	mu_assert_notnull(ctx, "validate ctx");

	size_t off = 0;
	size_t count = 0;
	while (off < sizeof(code)) {
		RzAnalysisOp op;
		rz_analysis_op_init(&op);
		int sz = rz_analysis_op(core->analysis, &op, off, code + off, sizeof(code) - off, RZ_ANALYSIS_OP_MASK_IL);
		mu_assert_true(sz > 0, "op decode size > 0");
		mu_assert_notnull(op.il_op, "expected lifted IL op");
		RzILValidateReport report = NULL;
		bool valid = rz_il_validate_effect(op.il_op, ctx, NULL, NULL, &report);
		if (!valid) {
			printf("Invalid IL at off %zu (opcode 0x%02x): %s\n", off, code[off], rz_str_get_null(report));
		}
		free(report);
		mu_assert_true(valid, "IL effect validates cleanly");
		rz_analysis_op_fini(&op);
		off += (size_t)sz;
		count++;
	}
	mu_assert_eq(count, 98, "all 98 lifted instructions validated");

	// Unmodeled opcodes must return NULL il_op
	static const ut8 unmodeled[] = { 0xb1, 0xb8, 0x00, 0x01, 0xbb, 0x00, 0x02 };
	for (size_t u = 0; u < sizeof(unmodeled);) {
		RzAnalysisOp op;
		rz_analysis_op_init(&op);
		int sz = rz_analysis_op(core->analysis, &op, u, unmodeled + u, sizeof(unmodeled) - u, RZ_ANALYSIS_OP_MASK_IL);
		mu_assert_true(sz > 0, "unmodeled op decoded");
		mu_assert_null(op.il_op, "unmodeled op returns NULL il_op");
		rz_analysis_op_fini(&op);
		u += (size_t)sz;
	}

	rz_il_validate_global_context_free(ctx);
	rz_analysis_il_vm_free(vm);
	rz_core_free(core);
	mu_end;
}

bool test_java_il_exec_int_arith_and_stack(void) {
	// ((10 - 3) * 4) ^ 0x15 -> 28 ^ 21 = 9; test dup_x1, swap, pop, shifts, div/rem, neg
	static const ut8 code[] = {
		0x10,
		0x0a, // bipush 10      -> [10]
		0x06, // iconst_3             -> [10, 3]
		0x64, // isub                 -> [7]
		0x07, // iconst_4             -> [7, 4]
		0x68, // imul                 -> [28]
		0x10,
		0x15, // bipush 21      -> [28, 21]
		0x82, // ixor                 -> [9]
		0x59, // dup                  -> [9, 9]
		0x05, // iconst_2             -> [9, 9, 2]
		0x5f, // swap                 -> [9, 2, 9]
		0x5a, // dup_x1               -> [9, 9, 2, 9]
		0x57, // pop                  -> [9, 9, 2]
		0x78, // ishl (9 << 2 = 36)   -> [9, 36]
		0x10,
		0xfb, // bipush -5      -> [9, 36, -5]
		0x6c, // idiv (36 / -5 = -7)  -> [9, -7]
		0x74, // ineg (7)             -> [9, 7]
		0x70, // irem (9 % 7 = 2)     -> [2]
		0x10,
		0xfc, // bipush -4      -> [2, -4]
		0x04, // iconst_1             -> [2, -4, 1]
		0x7a, // ishr (-4 >> 1 = -2)  -> [2, -2]
		0x04, // iconst_1             -> [2, -2, 1]
		0x7c, // iushr (0x7fffffff)   -> [2, 0x7fffffff]
		0x7e, // iand (2 & 0x7fffffff)-> [2]
		0x08, // iconst_5             -> [2, 5]
		0x80, // ior  (2 | 5 = 7)     -> [7]
		0x3c, // istore_1             -> local[1] = 7
		0x04, // iconst_1             -> [1]
		0x03, // iconst_0             -> [1, 0]
		0x6c, // idiv by 0 -> guarded no-op (stack stays [1, 0])
	};

	RzCore *core = java_core_new(code, sizeof(code));
	mu_assert_notnull(core, "core setup");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	rz_reg_setv(reg, "pc", 0);
	rz_reg_setv(reg, "sp", 0x800);
	rz_reg_setv(reg, "fp", 0x900);

	RzAnalysisILVM *vm = rz_analysis_il_vm_new(core->analysis, reg);
	mu_assert_notnull(vm, "il vm new");

	mu_assert_true(step_n(core, vm, 29), "step 29 int/stack ops");
	mu_assert_eq(read_be32_at(core, 0x904), 7, "local[1] == 7");
	mu_assert_eq(get_reg32(core, "sp"), 0x7f8, "div-by-0 left stack intact");

	rz_analysis_il_vm_free(vm);
	rz_core_free(core);
	mu_end;
}

bool test_java_il_exec_long_and_casts(void) {
	static const ut8 code[] = {
		0x11,
		0xff,
		0x80, // sipush -128 -> [0xffffff80]
		0x92, // i2c                     -> [0x0000ff80]
		0x93, // i2s                     -> [0xffffff80] (-128)
		0x91, // i2b                     -> [0xffffff80] (-128)
		0x85, // i2l                     -> [-128L]
		0x5c, // dup2                    -> [-128L, -128L]
		0x0a, // lconst_1                -> [-128L, -128L, 1L]
		0x61, // ladd                    -> [-128L, -127L]
		0x94, // lcmp (-128L < -127L)    -> [-1]
		0x3b, // istore_0                -> local[0] = -1
		0x0a, // lconst_1                -> [1L]
		0x10,
		0x20, // bipush 32         -> [1L, 32]
		0x79, // lshl (1L << 32)         -> [0x100000000L]
		0x40, // lstore_1                -> local[1..2] = 0x100000000L
		0x1f, // lload_1                 -> [0x100000000L]
		0x10,
		0x04, // bipush 4          -> [0x100000000L, 4]
		0x7d, // lushr                   -> [0x10000000L]
		0x88, // l2i                     -> [0x10000000]
		0x3e, // istore_3                -> local[3] = 0x10000000
	};

	RzCore *core = java_core_new(code, sizeof(code));
	mu_assert_notnull(core, "core setup");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	rz_reg_setv(reg, "pc", 0);
	rz_reg_setv(reg, "sp", 0x800);
	rz_reg_setv(reg, "fp", 0x900);

	RzAnalysisILVM *vm = rz_analysis_il_vm_new(core->analysis, reg);
	mu_assert_notnull(vm, "il vm new");

	mu_assert_true(step_n(core, vm, 19), "step 19 long/cast ops");
	mu_assert_eq(read_be32_at(core, 0x900), 0xffffffffu, "local[0] == -1 from lcmp");
	mu_assert_eq(read_be64_at(core, 0x904), 0x0000000100000000ULL, "local[1..2] == 1L << 32");
	mu_assert_eq(read_be32_at(core, 0x90c), 0x10000000u, "local[3] == 0x10000000");
	mu_assert_eq(get_reg32(core, "sp"), 0x800, "stack balanced");

	rz_analysis_il_vm_free(vm);
	rz_core_free(core);
	mu_end;
}

bool test_java_il_exec_loop_and_branches(void) {
	// Sum 1..5 in local[1] using iinc local[2] -1 and ifgt loop
	static const ut8 code[] = {
		0x03, // 0x00: iconst_0
		0x3c, // 0x01: istore_1 (sum = 0)
		0x08, // 0x02: iconst_5
		0x3d, // 0x03: istore_2 (i = 5)
		// loop (0x04):
		0x1b, // 0x04: iload_1
		0x1c, // 0x05: iload_2
		0x60, // 0x06: iadd
		0x3c, // 0x07: istore_1
		0x84,
		0x02,
		0xff, // 0x08: iinc 2 -1
		0x1c, // 0x0b: iload_2
		0x9d,
		0xff,
		0xf8, // 0x0c: ifgt -8 -> 0x04
		0x00, // 0x0f: nop
	};

	RzCore *core = java_core_new(code, sizeof(code));
	mu_assert_notnull(core, "core setup");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	rz_reg_setv(reg, "pc", 0);
	rz_reg_setv(reg, "sp", 0x800);
	rz_reg_setv(reg, "fp", 0x900);

	RzAnalysisILVM *vm = rz_analysis_il_vm_new(core->analysis, reg);
	mu_assert_notnull(vm, "il vm new");

	// 4 setup ops + 5 iterations * 7 ops + 1 final nop = 40 steps
	mu_assert_true(step_n(core, vm, 40), "step counted sum loop");
	mu_assert_eq(read_be32_at(core, 0x904), 15, "sum 1..5 == 15");
	mu_assert_eq(read_be32_at(core, 0x908), 0, "counter i == 0");
	mu_assert_eq(get_reg32(core, "pc"), 0x10, "pc reached end of loop");
	mu_assert_eq(get_reg32(core, "sp"), 0x800, "stack balanced after loop");

	rz_analysis_il_vm_free(vm);
	rz_core_free(core);
	mu_end;
}

bool test_java_il_exec_signed_rem_div_and_lshr(void) {
	// Verify JVMS §6.5 truncating remainder signs across all quadrants, INT32_MIN / -1 and % -1,
	// lrem with negative divisor, ldiv-by-0 guard, negative lshr, and backward goto_w.
	static const ut8 code[] = {
		// 7 % -3 == +1 -> local[0]
		0x10,
		0x07, // bipush 7
		0x10,
		0xfd, // bipush -3
		0x70, // irem -> +1
		0x3b, // istore_0
		// -7 % 3 == -1 -> local[1]
		0x10,
		0xf9, // bipush -7
		0x06, // iconst_3
		0x70, // irem -> -1
		0x3c, // istore_1
		// -7 % -3 == -1 -> local[2]
		0x10,
		0xf9, // bipush -7
		0x10,
		0xfd, // bipush -3
		0x70, // irem -> -1
		0x3d, // istore_2
		// INT32_MIN / -1 == INT32_MIN and INT32_MIN % -1 == 0 -> local[3], local[4]
		0x04, // iconst_1
		0x10,
		0x1f, // bipush 31
		0x78, // ishl -> 0x80000000 (INT32_MIN)
		0x59, // dup
		0x02, // iconst_m1
		0x6c, // idiv -> INT32_MIN
		0x3e, // istore_3
		0x02, // iconst_m1
		0x70, // irem -> 0
		0x36,
		0x04, // istore 4
		// 7L % -3L == +1L -> local[5..6]
		0x10,
		0x07, // bipush 7
		0x85, // i2l
		0x10,
		0xfd, // bipush -3
		0x85, // i2l
		0x71, // lrem -> +1L
		0x37,
		0x05, // lstore 5
		// -8L >> 1 == -4L (arithmetic lshr) -> local[7..8]
		0x10,
		0xf8, // bipush -8
		0x85, // i2l
		0x04, // iconst_1
		0x7b, // lshr -> -4L
		0x37,
		0x07, // lstore 7
		// ldiv by 0 guard (stack stays [1L, 0L]) + pop2 + pop2
		0x0a, // lconst_1
		0x09, // lconst_0
		0x6d, // ldiv by 0 -> guarded no-op
		0x58, // pop2
		0x58, // pop2
		// backward goto_w -5 (self-loop test: single step keeps pc unchanged)
		0xc8,
		0xff,
		0xff,
		0xff,
		0xfb, // goto_w -5
	};

	RzCore *core = java_core_new(code, sizeof(code));
	mu_assert_notnull(core, "core setup");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	rz_reg_setv(reg, "pc", 0);
	rz_reg_setv(reg, "sp", 0x800);
	rz_reg_setv(reg, "fp", 0x900);

	RzAnalysisILVM *vm = rz_analysis_il_vm_new(core->analysis, reg);
	mu_assert_notnull(vm, "il vm new");

	mu_assert_true(step_n(core, vm, 38), "step 38 signed div/rem/lshr ops");
	mu_assert_eq(read_be32_at(core, 0x900), 1u, "7 % -3 == +1");
	mu_assert_eq(read_be32_at(core, 0x904), 0xffffffffu, "-7 % 3 == -1");
	mu_assert_eq(read_be32_at(core, 0x908), 0xffffffffu, "-7 % -3 == -1");
	mu_assert_eq(read_be32_at(core, 0x90c), 0x80000000u, "INT32_MIN / -1 == INT32_MIN");
	mu_assert_eq(read_be32_at(core, 0x910), 0u, "INT32_MIN % -1 == 0");
	mu_assert_eq(read_be64_at(core, 0x914), 1ULL, "7L % -3L == +1L");
	mu_assert_eq(read_be64_at(core, 0x91c), (ut64)(st64)-4, "-8L >> 1 == -4L");
	mu_assert_eq(get_reg32(core, "sp"), 0x800, "stack balanced after ldiv-by-0 guard");

	ut32 goto_w_pc = get_reg32(core, "pc");
	mu_assert_true(step_n(core, vm, 1), "step backward goto_w");
	mu_assert_eq(get_reg32(core, "pc"), goto_w_pc - 5, "goto_w negative 32-bit branch target");

	rz_analysis_il_vm_free(vm);
	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_java_il_validate_all_lifted_opcodes);
	mu_run_test(test_java_il_exec_int_arith_and_stack);
	mu_run_test(test_java_il_exec_long_and_casts);
	mu_run_test(test_java_il_exec_loop_and_branches);
	mu_run_test(test_java_il_exec_signed_rem_div_and_lshr);
	return tests_passed != tests_run;
}

mu_main(all_tests)
