// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_core.h>
#include "minunit.h"

/* Expected states follow M68000PRM, sections 4 and 5, and CFPRM, sections 3
 * and 4. Test real encodings through the plugin, including its VAL and OPEX
 * interfaces; IL snapshots alone do not check these values or execution. */

static RzCore *m68k_core_new(const char *cpu) {
	rz_return_val_if_fail(cpu, NULL);
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	if (!rz_core_arch_configure(core, "m68k", 32, cpu, NULL, NULL) ||
		!rz_io_open_at(core->io, "malloc://0x1000", RZ_PERM_RWX, 0, 0, NULL)) {
		rz_core_free(core);
		return NULL;
	}
	rz_config_set_b(core->config, "cfg.bigendian", true);
	return core;
}

static bool m68k_decode(RzCore *core, RzAnalysisOp *op, const char *hex) {
	rz_return_val_if_fail(core && op && hex, false);
	ut8 bytes[32];
	int size = rz_hex_str2bin(hex, bytes);
	rz_analysis_op_init(op);
	return size > 0 && rz_analysis_op(core->analysis, op, 0x100, bytes, size, RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_OPEX) == size;
}

static bool m68k_value_reg(const RzAnalysisValue *value, const char *name, RzAnalysisValueAccess access) {
	rz_return_val_if_fail(name, false);
	mu_assert_notnull(value, "register value exists");
	mu_assert_eq(value->type, RZ_ANALYSIS_VAL_REG, "register value type");
	mu_assert_notnull(value->reg, "register exists");
	mu_assert_streq(value->reg->name, name, "register name");
	mu_assert_eq(value->access, access, "register access");
	return true;
}

static bool m68k_value_mem(const RzAnalysisValue *value, const char *base, int size, RzAnalysisValueAccess access) {
	rz_return_val_if_fail(base, false);
	mu_assert_notnull(value, "memory value exists");
	mu_assert_eq(value->type, RZ_ANALYSIS_VAL_MEM, "memory value type");
	mu_assert_notnull(value->reg, "base register exists");
	mu_assert_streq(value->reg->name, base, "base register");
	mu_assert_eq(value->memref, size, "memory access size");
	mu_assert_eq(value->access, access, "memory access direction");
	return true;
}

static bool m68k_opex_is(const RzAnalysisOp *op, const char *expected) {
	rz_return_val_if_fail(op && expected, false);
	mu_assert_notnull(op->opex, "operand metadata exists");
	char *json = rz_structured_data_to_json(op->opex);
	mu_assert_notnull(json, "operand metadata JSON");
	bool equal = rz_json_string_eq(json, expected);
	if (!equal) {
		fprintf(stderr, "OPEX: %s\nExpected: %s\n", json, expected);
	}
	free(json);
	return equal;
}

static bool test_m68k_hidden_fpu_destination(void) {
	RzCore *core = m68k_core_new("68020");
	mu_assert_notnull(core, "M68K core");
	const char *encodings[] = {
		"f2000025", "f2001fa5", /* frem fp0 / fp7 */
		"f2000026", "f2001fa6", /* fscale fp0 / fp7 */
		"f2000027", "f2001fa7", /* fsglmul fp0 / fp7 */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(encodings); i++) {
		RzAnalysisOp op;
		mu_assert_true(m68k_decode(core, &op, encodings[i]), "decode collapsed FPU instruction");
		const char *reg = i % 2 ? "fp7" : "fp0";
		mu_assert_eq(op.family, RZ_ANALYSIS_OP_FAMILY_FPU, "FPU family");
		mu_assert_true(m68k_value_reg(op.src[0], reg, RZ_ANALYSIS_ACC_R), "collapsed source");
		mu_assert_null(op.src[1], "one source");
		mu_assert_true(m68k_value_reg(op.dst, reg, RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W), "hidden destination is read/write");
		char *expected = rz_str_newf("{\"opex\":{\"operands\":[{\"type\":\"reg\",\"value\":\"%s\"},{\"type\":\"reg\",\"value\":\"%s\"}]}}", reg, reg);
		mu_assert_notnull(expected, "expected operand metadata");
		bool matches = m68k_opex_is(&op, expected);
		free(expected);
		mu_assert_true(matches, "materialized destination in OPEX");
		rz_analysis_op_fini(&op);
	}
	RzAnalysisOp op;
	mu_assert_true(m68k_decode(core, &op, "f2000522"), "fadd fp1, fp2");
	mu_assert_true(m68k_value_reg(op.src[0], "fp1", RZ_ANALYSIS_ACC_R), "explicit source");
	mu_assert_null(op.src[1], "no invented source");
	mu_assert_true(m68k_value_reg(op.dst, "fp2", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W), "explicit destination");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "f2000538"), "fcmp fp1, fp2");
	mu_assert_true(m68k_value_reg(op.src[0], "fp1", RZ_ANALYSIS_ACC_R), "comparison first source");
	mu_assert_true(m68k_value_reg(op.src[1], "fp2", RZ_ANALYSIS_ACC_R), "comparison second source");
	mu_assert_null(op.src[2], "two comparison sources");
	mu_assert_null(op.dst, "comparison does not write a data register");
	rz_analysis_op_fini(&op);

#ifdef RZ_CAPSTONE_HAS_M68K_PC_OFFSET
	/* FTST ignores the destination field, even when it differs from FPm. */
	mu_assert_true(m68k_decode(core, &op, "f200053a"), "FTST FP1");
	mu_assert_true(m68k_value_reg(op.src[0], "fp1", RZ_ANALYSIS_ACC_R), "FTST source");
	mu_assert_null(op.src[1], "no second FTST input");
	mu_assert_null(op.dst, "no FTST data destination");
	rz_analysis_op_fini(&op);
#endif

	const char *unary[] = { "f2000018", "f200003a" }; /* fabs fp0, ftst fp0 */
	for (size_t i = 0; i < RZ_ARRAY_SIZE(unary); i++) {
		mu_assert_true(m68k_decode(core, &op, unary[i]), "complete unary FPU instruction");
		mu_assert_true(m68k_value_reg(op.src[0], "fp0", RZ_ANALYSIS_ACC_R), "unary source");
		mu_assert_null(op.src[1], "no synthetic unary source");
		if (i == 0) {
			mu_assert_true(m68k_value_reg(op.dst, "fp0", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W), "unary destination");
		} else {
			mu_assert_null(op.dst, "ftst has no destination");
		}
		mu_assert_true(m68k_opex_is(&op, "{\"opex\":{\"operands\":[{\"type\":\"reg\",\"value\":\"fp0\"}]}}"), "complete unary operand is not duplicated");
		rz_analysis_op_fini(&op);
	}
	rz_core_free(core);
	mu_end;
}

#ifdef RZ_CAPSTONE_HAS_M68K_FP_FORMATS
static bool test_m68k_fp_formats(void) {
	RzCore *core = m68k_core_new("68040");
	mu_assert_notnull(core, "M68K core");
	RzAnalysisOp op;
	mu_assert_true(m68k_decode(core, &op, "f23c48003fff00008000000000000000"), "extended immediate");
	mu_assert_eq(op.family, RZ_ANALYSIS_OP_FAMILY_FPU, "extended FPU family");
	mu_assert_true(m68k_value_reg(op.dst, "fp0", RZ_ANALYSIS_ACC_W), "extended destination");
	mu_assert_true(m68k_opex_is(&op, "{\"opex\":{\"operands\":[{\"type\":\"fp_extended\",\"sign_exp\":16383,\"reserved\":0,\"significand\":9223372036854775808},{\"type\":\"reg\",\"value\":\"fp0\"}]}}"), "extended bits are retained");
	rz_analysis_op_fini(&op);
	mu_assert_true(m68k_decode(core, &op, "f23c4c00002500012345678901234567"), "packed immediate");
	mu_assert_eq(op.family, RZ_ANALYSIS_OP_FAMILY_FPU, "packed FPU family");
	mu_assert_true(m68k_value_reg(op.dst, "fp0", RZ_ANALYSIS_ACC_W), "packed destination");
	mu_assert_true(m68k_opex_is(&op, "{\"opex\":{\"operands\":[{\"type\":\"fp_packed\",\"header\":2424833,\"fraction\":2541551402847782247},{\"type\":\"reg\",\"value\":\"fp0\"}]}}"), "packed bits are retained");
	rz_analysis_op_fini(&op);

	const char *loads[] = { "f2104800", "f2104c00" }; /* fmove.x/p (a0), fp0 */
	for (size_t i = 0; i < RZ_ARRAY_SIZE(loads); i++) {
		mu_assert_true(m68k_decode(core, &op, loads[i]), "extended/packed load");
		mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_LOAD, "FP load type");
		mu_assert_eq(op.direction, RZ_ANALYSIS_OP_DIR_READ, "FP load direction");
		mu_assert_eq(op.refptr, 12, "FP memory representation occupies 12 bytes");
		mu_assert_true(m68k_value_mem(op.src[0], "a0", 12, RZ_ANALYSIS_ACC_R), "FP load source");
		mu_assert_true(m68k_value_reg(op.dst, "fp0", RZ_ANALYSIS_ACC_W), "FP load destination");
		rz_analysis_op_fini(&op);
	}
	const char *stores[] = { "f2116c7b", "f2127d30" }; /* static -5 / dynamic d3 k-factor */
	for (size_t i = 0; i < RZ_ARRAY_SIZE(stores); i++) {
		mu_assert_true(m68k_decode(core, &op, stores[i]), "packed store");
		mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_STORE, "k-factor is not the destination");
		mu_assert_eq(op.direction, RZ_ANALYSIS_OP_DIR_WRITE, "packed store direction");
		mu_assert_eq(op.refptr, 12, "packed store width");
		mu_assert_true(m68k_value_reg(op.src[0], i ? "fp2" : "fp0", RZ_ANALYSIS_ACC_R), "packed source");
		if (i) {
			mu_assert_true(m68k_value_reg(op.src[1], "d3", RZ_ANALYSIS_ACC_R), "dynamic k-factor");
		} else {
			mu_assert_notnull(op.src[1], "static k-factor");
			mu_assert_eq(op.src[1]->type, RZ_ANALYSIS_VAL_IMM, "static k-factor type");
			mu_assert_eq(op.src[1]->imm, -5, "signed static k-factor");
			mu_assert_eq(op.src[1]->access, RZ_ANALYSIS_ACC_R, "static k-factor access");
		}
		mu_assert_null(op.src[2], "only FP value and k-factor are sources");
		mu_assert_true(m68k_value_mem(op.dst, i ? "a2" : "a1", 12, RZ_ANALYSIS_ACC_W), "packed memory destination");
		rz_analysis_op_fini(&op);
	}
	rz_core_free(core);
	mu_end;
}
#endif

static void m68k_reset(RzCore *core, ut32 d0, ut32 d1, ut16 sr) {
	rz_return_if_fail(core);
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	rz_reg_setv(reg, "pc", 0x100);
	rz_reg_setv(reg, "d0", d0);
	rz_reg_setv(reg, "d1", d1);
	rz_reg_setv(reg, "a0", 0x400);
	rz_reg_setv(reg, "a1", 0x500);
	rz_reg_setv(reg, "a7", 0x800);
	rz_reg_setv(reg, "sr", sr);
}

static bool m68k_step(RzCore *core, const char *hex) {
	rz_return_val_if_fail(core && hex, false);
	ut8 bytes[32];
	int size = rz_hex_str2bin(hex, bytes);
	ut64 pc = rz_reg_getv(rz_analysis_get_reg(core->analysis), "pc");
	if (size <= 0 || !rz_io_write_at(core->io, pc, bytes, size)) {
		return false;
	}
	RzAnalysisILVM *vm = rz_analysis_il_vm_new(core->analysis, rz_analysis_get_reg(core->analysis));
	if (!vm) {
		return false;
	}
	RzAnalysisILStepResult result = rz_analysis_il_vm_step(core->analysis, vm, rz_analysis_get_reg(core->analysis), core->cons);
	rz_analysis_il_vm_free(vm);
	if (result != RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS) {
		fprintf(stderr, "M68K step %s at 0x%" PFMT64x ": result %d\n", hex, pc, result);
		return false;
	}
	return true;
}

/* Bit n gives the condition's value for NZVC == n (M68000PRM table 3-19).
 * This truth table is independent of the lifter's Boolean expressions. */
static const ut16 condition_truth[] = {
	0xffff, 0x0000, 0x0505, 0xfafa, 0x5555, 0xaaaa, 0x0f0f, 0xf0f0,
	0x3333, 0xcccc, 0x00ff, 0xff00, 0xcc33, 0x33cc, 0x0c03, 0xf3fc
};

static bool test_m68k_bcc_conditions(void) {
	RzCore *core = m68k_core_new("68020");
	mu_assert_notnull(core, "M68K core");
	for (ut8 condition = 2; condition < 16; condition++) {
		char hex[5];
		snprintf(hex, sizeof(hex), "%02x10", 0x60 | condition);
		for (ut8 flags = 0; flags < 16; flags++) {
			m68k_reset(core, 0x12345678, 0, 0x2010 | flags);
			mu_assert_true(m68k_step(core, hex), "Bcc executes");
			bool taken = (condition_truth[condition] >> flags) & 1;
			mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "pc"), taken ? 0x112 : 0x102, "Bcc target or fallthrough");
			mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "sr"), 0x2010 | flags, "Bcc preserves SR");
			mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "d0"), 0x12345678, "Bcc preserves data register");
		}
	}
	rz_core_free(core);
	mu_end;
}

static bool test_m68k_scc_conditions(void) {
	RzCore *core = m68k_core_new("68020");
	mu_assert_notnull(core, "M68K core");
	for (ut8 condition = 0; condition < 16; condition++) {
		for (ut8 flags = 0; flags < 16; flags++) {
			ut8 expected = (condition_truth[condition] >> flags) & 1 ? 0xff : 0;
			for (int memory = 0; memory < 2; memory++) {
				char hex[5];
				snprintf(hex, sizeof(hex), "%02x%02x", 0x50 | condition, memory ? 0xd0 : 0xc0);
				m68k_reset(core, 0x12345678, 0, 0x2010 | flags);
				ut8 bytes[] = { 0xaa, 0x55 };
				mu_assert_true(rz_io_write_at(core->io, 0x400, bytes, sizeof(bytes)), "initialize Scc memory");
				mu_assert_true(m68k_step(core, hex), "Scc executes");
				mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "pc"), 0x102, "Scc advances PC");
				mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "sr"), 0x2010 | flags, "Scc preserves SR");
				mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "d0"), memory ? 0x12345678 : 0x12345600 | expected, "Scc only changes destination byte");
				mu_assert_eq(rz_io_nread_at(core->io, 0x400, bytes, sizeof(bytes)), sizeof(bytes), "read Scc memory");
				mu_assert_eq(bytes[0], memory ? expected : 0xaa, "Scc memory byte");
				mu_assert_eq(bytes[1], 0x55, "Scc preserves adjacent memory");
			}
		}
	}
	rz_core_free(core);
	mu_end;
}

static bool test_m68k_dbcc_conditions(void) {
	RzCore *core = m68k_core_new("68020");
	mu_assert_notnull(core, "M68K core");
	for (ut8 condition = 0; condition < 16; condition++) {
		char hex[9];
		snprintf(hex, sizeof(hex), "%02xc8fffc", 0x50 | condition);
		for (ut8 flags = 0; flags < 16; flags++) {
			for (ut32 counter = 0; counter <= 2; counter += 2) {
				m68k_reset(core, 0x12340000 | counter, 0, 0x2010 | flags);
				mu_assert_true(m68k_step(core, hex), "DBcc executes");
				bool satisfied = (condition_truth[condition] >> flags) & 1;
				ut32 expected = satisfied ? counter : (ut16)(counter - 1);
				mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "d0"), 0x12340000 | expected, "DBcc decrements only the low word when false");
				mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "pc"), !satisfied && counter ? 0xfe : 0x104, "DBcc branch, expiry, or condition-true fallthrough");
				mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "sr"), 0x2010 | flags, "DBcc preserves SR");
			}
		}
	}
	rz_core_free(core);
	mu_end;
}

static bool test_m68k_pmmu_branch_cpu(void) {
	const char *cpus[] = { "68030", "68040", "68060" };
	const ut8 pbcc[] = { 0xf0, 0x81, 0xff, 0xfc };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cpus); i++) {
		RzCore *core = m68k_core_new(cpus[i]);
		mu_assert_notnull(core, "M68K core");
		RzAnalysisOp op;
		mu_assert_eq(rz_analysis_op(core->analysis, &op, 0, pbcc, sizeof(pbcc), RZ_ANALYSIS_OP_MASK_ALL), 2, "only the illegal opcode is consumed");
		mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_ILL, "PBcc requires the external MC68851");
		mu_assert_eq(op.jump, UT64_MAX, "illegal instruction has no branch target");
		mu_assert_eq(op.fail, UT64_MAX, "illegal instruction has no fallthrough edge");
		rz_analysis_op_fini(&op);

		RzAsmOp asmop;
		mu_assert_eq(rz_asm_disassemble(core->rasm, &asmop, pbcc, sizeof(pbcc)), 2, "disassembly consumes the same opcode");
		mu_assert_streq(rz_asm_op_get_asm(&asmop), "invalid", "PBcc is invalid on this CPU");
		rz_asm_op_fini(&asmop);
		rz_core_free(core);
	}
	mu_end;
}

static bool test_m68k_branch_widths_and_calls(void) {
	const struct {
		const char *cpu;
		const char *hex;
		ut32 target;
		bool call;
	} cases[] = {
		{ "68000", "6010", 0x112, false },
		{ "68000", "60f0", 0xf2, false },
		{ "68000", "60000020", 0x122, false },
		{ "68000", "6000ffe0", 0xe2, false },
		{ "68020", "60ff00000040", 0x142, false },
		{ "68020", "60ffffffffc0", 0xc2, false },
		{ "68000", "6110", 0x112, true },
		{ "68000", "61f0", 0xf2, true },
		{ "68000", "61000020", 0x122, true },
		{ "68000", "6100ffe0", 0xe2, true },
		{ "68020", "61ff00000040", 0x142, true },
		{ "68020", "61ffffffffc0", 0xc2, true },
		{ "68000", "4ed0", 0x400, false }, /* jmp (a0) */
		{ "68000", "4ef900000420", 0x420, false },
		{ "68000", "4e90", 0x400, true }, /* jsr (a0) */
		{ "68000", "4eb900000420", 0x420, true },
		{ "68000", "4ebafffc", 0xfe, true }, /* PC-relative jsr */
		{ "68000", "4eaf0004", 0x804, true }, /* target must use A7 before pushing */
#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
		{ "cfv4e", "6010", 0x112, false },
		{ "cfv4e", "61ff00000040", 0x142, true },
		{ "cfv1", "4e90", 0x400, true },
#endif
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzCore *core = m68k_core_new(cases[i].cpu);
		mu_assert_notnull(core, "M68K core");
		m68k_reset(core, 0, 0, 0x201f);
		mu_assert_true(m68k_step(core, cases[i].hex), "branch/call executes");
		mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "pc"), cases[i].target, "branch/call target");
		mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "sr"), 0x201f, "branch/call preserves SR");
		mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "a7"), cases[i].call ? 0x7fc : 0x800, "call pushes one longword");
		if (cases[i].call) {
			ut8 bytes[4];
			ut32 next = 0x100 + strlen(cases[i].hex) / 2;
			mu_assert_eq(rz_io_nread_at(core->io, 0x7fc, bytes, sizeof(bytes)), sizeof(bytes), "read return address");
			mu_assert_eq(rz_read_be32(bytes), next, "big-endian return address follows the full instruction");
			mu_assert_true(m68k_step(core, "4e75"), "RTS executes at call target");
			mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "pc"), next, "RTS returns to caller");
			mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "a7"), 0x800, "RTS restores stack pointer");
			mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "sr"), 0x201f, "RTS preserves SR");
		}
		rz_core_free(core);
	}
	mu_end;
}

static bool test_m68k_integer_results_and_flags(void) {
	const struct {
		const char *instruction;
		const char *hex;
		ut32 d0, d1;
		ut16 sr;
		ut32 result;
		ut16 flags;
		ut16 mask; /* Zero checks all SR bits; omit architecturally undefined flags. */
	} cases[] = {
		{ "move.b d1,d0", "1001", 0x12345678, 0x80, 0x201f, 0x12345680, 0x2018, 0 },
		{ "move.w d1,d0", "3001", 0x12345678, 0, 0x201f, 0x12340000, 0x2014, 0 },
		{ "move.l d1,d0", "2001", 0, 0x87654321, 0x201f, 0x87654321, 0x2018, 0 },
		{ "moveq -1,d0", "70ff", 0, 0, 0x201f, 0xffffffff, 0x2018, 0 },
		{ "add.b d1,d0 carry", "d001", 0x123400ff, 1, 0x2000, 0x12340000, 0x2015, 0 },
		{ "add.w d1,d0 overflow", "d041", 0x12347fff, 1, 0x2010, 0x12348000, 0x200a, 0 },
		{ "add.l d1,d0 carry", "d081", 0xffffffff, 1, 0x2000, 0, 0x2015, 0 },
		{ "addi.w 1,d0", "06400001", 0x1234ffff, 0, 0x2000, 0x12340000, 0x2015, 0 },
		{ "addq.l 1,d0", "5280", 0x7fffffff, 0, 0x2010, 0x80000000, 0x200a, 0 },
		{ "sub.b d1,d0 borrow", "9001", 0x12340000, 1, 0x2000, 0x123400ff, 0x2019, 0 },
		{ "sub.w d1,d0 overflow", "9041", 0x12348000, 1, 0x2010, 0x12347fff, 0x2002, 0 },
		{ "sub.l d1,d0 zero", "9081", 1, 1, 0x201f, 0, 0x2004, 0 },
		{ "subi.w 1,d0", "04400001", 0x12340000, 0, 0x2000, 0x1234ffff, 0x2019, 0 },
		{ "subq.l 1,d0", "5380", 0, 0, 0x2000, 0xffffffff, 0x2019, 0 },
		{ "cmp.w d1,d0 borrow", "b041", 1, 2, 0x2010, 1, 0x2019, 0 },
		{ "cmp.w d1,d0 equal", "b041", 2, 2, 0x2010, 2, 0x2014, 0 },
		{ "tst.b d0", "4a00", 0x12340000, 0, 0x201f, 0x12340000, 0x2014, 0 },
		{ "and.l d1,d0", "c081", 0xf000000f, 0x0ffffff0, 0x201f, 0, 0x2014, 0 },
		{ "or.l d1,d0", "8081", 0x80000000, 1, 0x201f, 0x80000001, 0x2018, 0 },
		{ "eor.l d1,d0", "b380", 0x80000001, 0x80000000, 0x201f, 1, 0x2010, 0 },
		{ "clr.b d0", "4200", 0x123456ff, 0, 0x201f, 0x12345600, 0x2014, 0 },
		{ "neg.b d0 overflow", "4400", 0x12345680, 0, 0x2000, 0x12345680, 0x201b, 0 },
		{ "neg.l d0 zero", "4480", 0, 0, 0x201f, 0, 0x2004, 0 },
		{ "not.b d0", "4600", 0x123456ff, 0, 0x201f, 0x12345600, 0x2014, 0 },
		{ "ext.w d0", "4880", 0x12340080, 0, 0x201f, 0x1234ff80, 0x2018, 0 },
		{ "swap d0", "4840", 0x12345678, 0, 0x201f, 0x56781234, 0x2010, 0 },
		{ "asl.w 1,d0 overflow", "e340", 0x12344000, 0, 0x2010, 0x12348000, 0x200a, 0 },
		{ "lsl.w 1,d0 carry", "e348", 0x12348000, 0, 0x2000, 0x12340000, 0x2015, 0 },
		{ "asr.w 1,d0", "e240", 0x12348001, 0, 0x2000, 0x1234c000, 0x2019, 0 },
		{ "lsr.w 1,d0", "e248", 0x12348001, 0, 0x2000, 0x12344000, 0x2011, 0 },
		{ "rol.w 1,d0", "e358", 0x12348000, 0, 0x2010, 0x12340001, 0x2011, 0 },
		{ "ror.w 1,d0", "e258", 0x12340001, 0, 0x2010, 0x12348000, 0x2019, 0 },
		{ "roxl.w 1,d0", "e350", 0x12340000, 0, 0x2010, 0x12340001, 0x2000, 0 },
		{ "roxr.w 1,d0", "e250", 0x12340001, 0, 0x2000, 0x12340000, 0x2015, 0 },
		{ "muls.w d1,d0", "c1c1", 0x1234fffe, 3, 0x201f, 0xfffffffa, 0x2018, 0 },
		{ "mulu.w d1,d0", "c0c1", 0xffff, 2, 0x201f, 0x1fffe, 0x2010, 0 },
		{ "divs.w d1,d0", "81c1", 0xfffffff9, 2, 0x201f, 0xfffffffd, 0x2018, 0 },
		{ "divu.w d1,d0", "80c1", 7, 2, 0x201f, 0x00010003, 0x2010, 0 },
		{ "divu.w quotient overflow", "80c1", 0x10000, 1, 0x2010, 0x10000, 0x2012, 0xfff3 },
	};
	RzCore *core = m68k_core_new("68020");
	mu_assert_notnull(core, "M68K core");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		m68k_reset(core, cases[i].d0, cases[i].d1, cases[i].sr);
		mu_assert_true(m68k_step(core, cases[i].hex), cases[i].instruction);
		mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "d0"), cases[i].result, cases[i].instruction);
		ut16 mask = cases[i].mask ? cases[i].mask : UT16_MAX;
		mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "sr") & mask, cases[i].flags & mask, cases[i].instruction);
		mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "d1"), cases[i].d1, "source register is preserved");
		mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "pc"), 0x100 + strlen(cases[i].hex) / 2, "integer instruction advances PC");
	}
	rz_core_free(core);
	mu_end;
}

static bool test_m68k_data_transfers(void) {
	RzCore *core = m68k_core_new("68020");
	mu_assert_notnull(core, "M68K core");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	m68k_reset(core, 0x8000, 0, 0x201f);
	mu_assert_true(m68k_step(core, "3040"), "movea.w d0,a0");
	mu_assert_eq(rz_reg_getv(reg, "a0"), 0xffff8000, "MOVEA sign extends a word");
	mu_assert_eq(rz_reg_getv(reg, "sr"), 0x201f, "MOVEA preserves SR");
	m68k_reset(core, 0, 0, 0x201f);
	mu_assert_true(m68k_step(core, "41e8fffc"), "lea -4(a0),a0");
	mu_assert_eq(rz_reg_getv(reg, "a0"), 0x3fc, "LEA computes address without loading memory");
	mu_assert_eq(rz_reg_getv(reg, "sr"), 0x201f, "LEA preserves SR");
	m68k_reset(core, 0x12345678, 0, 0x201f);
	mu_assert_true(m68k_step(core, "20c0"), "move.l d0,(a0)+");
	ut8 bytes[4];
	mu_assert_eq(rz_io_nread_at(core->io, 0x400, bytes, sizeof(bytes)), sizeof(bytes), "read stored longword");
	mu_assert_eq(rz_read_be32(bytes), 0x12345678, "MOVE stores big endian");
	mu_assert_eq(rz_reg_getv(reg, "a0"), 0x404, "MOVE postincrement");
	mu_assert_eq(rz_reg_getv(reg, "sr"), 0x2010, "MOVE store flags");
	mu_assert_true(m68k_step(core, "2220"), "move.l -(a0),d1");
	mu_assert_eq(rz_reg_getv(reg, "d1"), 0x12345678, "MOVE loads big endian");
	mu_assert_eq(rz_reg_getv(reg, "a0"), 0x400, "MOVE predecrement");
	m68k_reset(core, 0, 0, 0x201f);
	mu_assert_true(m68k_step(core, "4850"), "pea (a0)");
	mu_assert_eq(rz_reg_getv(reg, "a7"), 0x7fc, "PEA stack delta");
	mu_assert_eq(rz_io_nread_at(core->io, 0x7fc, bytes, sizeof(bytes)), sizeof(bytes), "read pushed effective address");
	mu_assert_eq(rz_read_be32(bytes), 0x400, "PEA pushes address");
	mu_assert_eq(rz_reg_getv(reg, "sr"), 0x201f, "PEA preserves SR");
	m68k_reset(core, 0, 0, 0x201f);
	mu_assert_true(m68k_step(core, "4e50fff8"), "link a0,-8");
	mu_assert_eq(rz_reg_getv(reg, "a0"), 0x7fc, "LINK frame pointer");
	mu_assert_eq(rz_reg_getv(reg, "a7"), 0x7f4, "LINK reserves stack space");
	mu_assert_true(m68k_step(core, "4e58"), "unlk a0");
	mu_assert_eq(rz_reg_getv(reg, "a0"), 0x400, "UNLK restores frame pointer");
	mu_assert_eq(rz_reg_getv(reg, "a7"), 0x800, "UNLK restores stack");
	mu_assert_eq(rz_reg_getv(reg, "sr"), 0x201f, "LINK/UNLK preserve SR");
	rz_core_free(core);
	mu_end;
}

static bool m68k_opex_field(const RzAnalysisOp *op, size_t index, const char *key,
	const char *expected) {
	rz_return_val_if_fail(op && key && expected, false);
	mu_assert_notnull(op->opex, "operand metadata exists");
	char *text = rz_structured_data_to_json(op->opex);
	char *expected_text = rz_str_dup(expected);
	mu_assert_notnull(text, "operand JSON");
	mu_assert_notnull(expected_text, "expected JSON");
	RzJson *json = rz_json_parse(text);
	RzJson *expected_json = rz_json_parse(expected_text);
	const RzJson *opex = json ? rz_json_get(json, "opex") : NULL;
	const RzJson *operands = opex ? rz_json_get(opex, "operands") : NULL;
	const RzJson *operand = operands ? rz_json_item(operands, index) : NULL;
	const RzJson *field = operand ? operand->children.first : NULL;
	while (field && (!field->key || strcmp(field->key, key))) {
		field = field->next;
	}
	bool matches = field && expected_json && rz_json_eq(field, expected_json);
	if (!matches) {
		fprintf(stderr, "operand %zu %s: expected %s\n", index, key, expected);
	}
	rz_json_free(expected_json);
	rz_json_free(json);
	free(expected_text);
	free(text);
	return matches;
}

#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
static bool test_m68k_coldfire_profiles(void) {
	RzCore *core = m68k_core_new("68020");
	mu_assert_notnull(core, "M68K core");
	const RzAsmPlugin *plugin = rz_asm_plugin_current(core->rasm);
	mu_assert_notnull(plugin, "M68K assembler plugin");
	mu_assert_notnull(plugin->get_cpu_desc, "CPU descriptions callback");
	char **descriptions = plugin->get_cpu_desc();
	const char *cpus[] = { "cfv1", "cfv2", "cfv3", "cfv4", "cfv4e", "cfv5", "coldfire" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cpus); i++) {
		bool listed = false;
		for (size_t j = 0; descriptions[j]; j += 2) {
			if (!strcmp(descriptions[j], cpus[i])) {
				listed = descriptions[j + 1] && *descriptions[j + 1];
				break;
			}
		}
		mu_assert_true(listed, "ColdFire profile has a description");
		mu_assert_true(rz_core_arch_configure(core, "m68k", 32, cpus[i], NULL, NULL), "select ColdFire profile");
		RzAnalysisOp op;
		mu_assert_true(m68k_decode(core, &op, "101f"), "MOVE.B (A7)+,D0 on ColdFire");
		mu_assert_true(m68k_value_mem(op.src[0], "a7", 1, RZ_ANALYSIS_ACC_R), "byte load source");
		rz_analysis_op_fini(&op);
		m68k_reset(core, 0, 0, 0x2010);
		mu_assert_true(m68k_step(core, "101f"), "byte load executes on selected CPU");
		mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "a7"), 0x801, "ColdFire A7 byte increment");
		mu_assert_true(rz_core_arch_configure(core, "m68k", 32, "68020", NULL, NULL), "switch back to classic M68K");
		m68k_reset(core, 0, 0, 0x2010);
		mu_assert_true(m68k_step(core, "101f"), "byte load executes on classic CPU");
		mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "a7"), 0x802, "ColdFire mode does not leak into classic execution");
	}
	rz_core_free(core);
	mu_end;
}

static bool test_m68k_coldfire_acc_copy(void) {
	const char *cpus[] = { "coldfire", "cfv4e", "cfv5" };
	/* Signed integer, unsigned integer, and fractional MACSR modes. */
	const ut32 modes[] = { 0, 0x40, 0x20 };
	for (size_t cpu = 0; cpu < RZ_ARRAY_SIZE(cpus); cpu++) {
		RzCore *core = m68k_core_new(cpus[cpu]);
		mu_assert_notnull(core, "ColdFire core");
		RzReg *reg = rz_analysis_get_reg(core->analysis);
		for (size_t mode = 0; mode < RZ_ARRAY_SIZE(modes); mode++) {
			for (ut32 ev = 0; ev <= 1; ev++) {
				m68k_reset(core, 0, 0, 0x201f);
				rz_reg_setv(reg, "acc0", 0x12345678);
				rz_reg_setv(reg, "acc1", 0);
				rz_reg_setv(reg, "accext01", 1);
				rz_reg_setv(reg, "macsr", 0x100 | modes[mode] | ev);
				mu_assert_true(m68k_step(core, "a310"), "MOVE ACC0,ACC1 executes and releases its IL tree");
				mu_assert_eq(rz_reg_getv(reg, "acc0"), 0x12345678, "source accumulator is preserved");
				mu_assert_eq(rz_reg_getv(reg, "acc1"), 0x12345678, "destination accumulator is copied");
				mu_assert_eq(rz_reg_getv(reg, "accext01"), 0x00010001, "accumulator extension is copied");
				/* The value overflows 32-bit integer storage but fits fractional
				 * storage. EMAC recomputes EV; original MAC preserves it. PAV0
				 * remains set and is copied to PAV1 and V; N and Z are clear. */
				ut32 expected_ev = cpu == 0 ? ev : (mode == 2 ? 0 : 1);
				mu_assert_eq(rz_reg_getv(reg, "macsr"), 0x302 | modes[mode] | expected_ev, "MACSR after accumulator copy");
				mu_assert_eq(rz_reg_getv(reg, "sr"), 0x201f, "accumulator copy preserves SR");
				mu_assert_eq(rz_reg_getv(reg, "pc"), 0x102, "accumulator copy advances PC");
			}
		}
		rz_core_free(core);
	}
	mu_end;
}

static bool test_m68k_coldfire_values(void) {
	RzCore *core = m68k_core_new("cfv1");
	mu_assert_notnull(core, "ColdFire core");
	RzAnalysisOp op;
	mu_assert_true(m68k_decode(core, &op, "a140"), "MOV3Q on CFv1");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_MOV, "MOV3Q type");
	mu_assert_notnull(op.src[0], "MOV3Q immediate");
	mu_assert_eq(op.src[0]->imm, UT32_MAX, "MOV3Q encodes minus one");
	mu_assert_true(m68k_value_reg(op.dst, "d0", RZ_ANALYSIS_ACC_W), "MOV3Q destination");
	rz_analysis_op_fini(&op);
	const char *unary[] = { "00c0", "02c0", "04c0", "4c80" }; /* BITREV, BYTEREV, FF1, SATS */
	for (size_t i = 0; i < RZ_ARRAY_SIZE(unary); i++) {
		mu_assert_true(m68k_decode(core, &op, unary[i]), "ColdFire unary operation");
		mu_assert_true(m68k_value_reg(op.src[0], "d0", RZ_ANALYSIS_ACC_R), "unary source");
		mu_assert_true(m68k_value_reg(op.dst, "d0", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W), "unary destination");
		rz_analysis_op_fini(&op);
	}
	const char *casts[] = { "7100", "7180", "7110", "7190" }; /* MVS/MVZ from D0/(A0) */
	for (size_t i = 0; i < RZ_ARRAY_SIZE(casts); i++) {
		mu_assert_true(m68k_decode(core, &op, casts[i]), "ColdFire sign/zero extension");
		mu_assert_eq(op.type, i < 2 ? RZ_ANALYSIS_OP_TYPE_CAST : RZ_ANALYSIS_OP_TYPE_LOAD, "cast or load type");
		mu_assert_eq(op.sign, !(i % 2), "MVS is signed; MVZ is unsigned");
		if (i < 2) {
			mu_assert_true(m68k_value_reg(op.src[0], "d0", RZ_ANALYSIS_ACC_R), "cast source");
		} else {
			mu_assert_true(m68k_value_mem(op.src[0], "a0", 1, RZ_ANALYSIS_ACC_R), "cast memory source");
		}
		mu_assert_true(m68k_value_reg(op.dst, "d0", RZ_ANALYSIS_ACC_W), "cast destination");
		rz_analysis_op_fini(&op);
	}
	mu_assert_true(m68k_decode(core, &op, "40e746fc24d2"), "STRLDSR");
	mu_assert_eq(op.stackptr, -4, "STRLDSR stack delta");
	mu_assert_notnull(op.src[0], "STRLDSR immediate");
	mu_assert_eq(op.src[0]->imm, 0x24d2, "STRLDSR new SR");
	mu_assert_true(m68k_value_reg(op.src[1], "sr", RZ_ANALYSIS_ACC_R), "STRLDSR reads old SR");
	mu_assert_true(m68k_value_reg(op.dst, "sr", RZ_ANALYSIS_ACC_W), "STRLDSR writes SR");
	rz_analysis_op_fini(&op);
	const char *transfers[] = { "fc900000", "fd900000", "fe900000", "ff900000" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(transfers); i++) {
		mu_assert_true(m68k_decode(core, &op, transfers[i]), "coprocessor memory transfer");
		if (i % 2) {
			mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_STORE, "coprocessor store");
			mu_assert_true(m68k_value_mem(op.dst, "a0", 4, RZ_ANALYSIS_ACC_W), "coprocessor store destination");
			mu_assert_null(op.src[0], "coprocessor store has no CPU source");
		} else {
			mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_LOAD, "coprocessor load");
			mu_assert_true(m68k_value_mem(op.src[0], "a0", 4, RZ_ANALYSIS_ACC_R), "coprocessor load source");
			mu_assert_null(op.dst, "coprocessor load has no CPU destination");
		}
		rz_analysis_op_fini(&op);
	}
	mu_assert_true(rz_core_arch_configure(core, "m68k", 32, "cfv4e", NULL, NULL), "select EMAC");
	mu_assert_true(m68k_decode(core, &op, "a1c0"), "MOVCLR");
	mu_assert_true(m68k_value_reg(op.src[0], "acc0", RZ_ANALYSIS_ACC_R), "MOVCLR accumulator source");
	mu_assert_true(m68k_value_reg(op.dst, "d0", RZ_ANALYSIS_ACC_W), "MOVCLR destination");
	rz_analysis_op_fini(&op);

	/* The flags are part of OPEX's numeric interface: lower=1, upper=2,
	 * left=4, right=8, masked memory=16. */
	const char *macs[] = { "a293a2a9", "a293a4a9" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(macs); i++) {
		mu_assert_true(m68k_decode(core, &op, macs[i]), "MAC with register halves, shift, and masked load");
		mu_assert_true(m68k_opex_field(&op, 0, "value", "\"a1\""), "MAC first register");
		mu_assert_true(m68k_opex_field(&op, 0, "flags", "1"), "MAC lower half");
		mu_assert_true(m68k_opex_field(&op, 1, "flags", "2"), "MAC upper half");
		mu_assert_true(m68k_opex_field(&op, 2, "type", "\"shift\""), "MAC shift operand");
		mu_assert_true(m68k_opex_field(&op, 2, "flags", i ? "8" : "4"), "MAC shift direction");
		mu_assert_true(m68k_opex_field(&op, 3, "flags", "16"), "MAC masked memory");
		mu_assert_true(m68k_value_reg(op.dst, "acc0", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W), "MAC accumulator destination");
		rz_analysis_op_fini(&op);
	}
	rz_core_free(core);
	mu_end;
}

#endif

static bool test_m68k_bit_operands(void) {
	RzCore *core = m68k_core_new("68020");
	mu_assert_notnull(core, "M68K core");
	RzAnalysisOp op;
	const RzAnalysisValueAccess rw = RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W;

	mu_assert_true(m68k_decode(core, &op, "0310"), "BTST D1,(A0)");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_ACMP, "test one bit");
	mu_assert_eq(op.direction, RZ_ANALYSIS_OP_DIR_READ, "read-only bit test");
	mu_assert_true(m68k_value_reg(op.src[0], "d1", RZ_ANALYSIS_ACC_R), "bit number");
	mu_assert_true(m68k_value_mem(op.src[1], "a0", 1, RZ_ANALYSIS_ACC_R), "tested byte");
	mu_assert_null(op.dst, "BTST leaves the tested value intact");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "08510003"), "BCHG #3,(A1)");
	mu_assert_eq(op.direction, RZ_ANALYSIS_OP_DIR_READ | RZ_ANALYSIS_OP_DIR_WRITE, "change one bit");
	mu_assert_true(m68k_value_mem(op.dst, "a1", 1, rw), "modified byte");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "e4d0"), "ROXR.W (A0)");
	mu_assert_true(m68k_value_mem(op.dst, "a0", 2, rw), "rotated word");
	mu_assert_true(m68k_value_reg(op.src[1], "ccr", RZ_ANALYSIS_ACC_R), "extend input");
	rz_analysis_op_fini(&op);

#ifdef RZ_CAPSTONE_HAS_M68K_PC_OFFSET
	const ut8 btst[] = { 0x08, 0x3a, 0x00, 0x05, 0x7f, 0xfe };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(core->analysis, &op, 0x100, btst, sizeof(btst), RZ_ANALYSIS_OP_MASK_BASIC), sizeof(btst), "BTST without VAL");
	mu_assert_eq(op.direction, RZ_ANALYSIS_OP_DIR_READ, "BASIC identifies the memory read");
	mu_assert_eq(op.ptr, 0x8102, "PC points to the EA extension after the bit number");
	mu_assert_eq(op.refptr, 1, "BASIC knows the size of the tested byte");
	mu_assert_null(op.src[0], "no VAL allocation for BASIC");
	rz_analysis_op_fini(&op);
#endif

#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
	mu_assert_true(m68k_decode(core, &op, "e9c418a3"), "BFEXTU D4{D2:D3},D1");
	mu_assert_true(m68k_value_reg(op.src[0], "d4", RZ_ANALYSIS_ACC_R), "field container");
	mu_assert_true(m68k_value_reg(op.src[1], "d2", RZ_ANALYSIS_ACC_R), "offset");
	mu_assert_true(m68k_value_reg(op.src[2], "d3", RZ_ANALYSIS_ACC_R), "width");
	mu_assert_true(m68k_value_reg(op.dst, "d1", RZ_ANALYSIS_ACC_W), "extracted field");
	mu_assert_true(m68k_opex_field(&op, 0, "offset_reg", "\"d2\""), "dynamic offset in OPEX");
	mu_assert_true(m68k_opex_field(&op, 0, "width_reg", "\"d3\""), "dynamic width in OPEX");
	mu_assert_false(op.sign, "zero extension");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "ebd403c0"), "BFEXTS (A4){15:32},D0");
	mu_assert_true(op.sign, "sign extension");
	mu_assert_true(m68k_value_mem(op.src[0], "a4", 5, RZ_ANALYSIS_ACC_R), "field spans five bytes");
	mu_assert_eq(op.src[0]->delta, 1, "first byte of the field");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "efd418a3"), "BFINS D1,(A4){D2:D3}");
	mu_assert_true(m68k_value_reg(op.src[0], "d1", RZ_ANALYSIS_ACC_R), "inserted data");
	mu_assert_true(m68k_value_mem(op.dst, "a4", 0, rw), "dynamic field has no fixed size");
	mu_assert_eq(op.refptr, 0, "no invented access size");
	rz_analysis_op_fini(&op);
#endif
	rz_core_free(core);
	mu_end;
}

static bool test_m68k_conditional_and_packed_operands(void) {
	RzCore *core = m68k_core_new("68020");
	mu_assert_notnull(core, "M68K core");
	RzAnalysisOp op;
	const RzAnalysisValueAccess rw = RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W;

	mu_assert_true(m68k_decode(core, &op, "0ad20081"), "CAS.B D1,D2,(A2)");
	mu_assert_eq(op.family, RZ_ANALYSIS_OP_FAMILY_THREAD, "atomic operation");
	mu_assert_true(m68k_value_reg(op.src[0], "d1", rw), "Dc updated on mismatch");
	mu_assert_true(m68k_value_reg(op.src[1], "d2", RZ_ANALYSIS_ACC_R), "Du is read only");
	mu_assert_true(m68k_value_mem(op.dst, "a2", 1, rw), "conditional memory write");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "0cfc808090c1"), "CAS2.W D0:D1,D2:D3,(A0):(A1)");
	mu_assert_true(m68k_value_mem(op.dst, "a0", 2, rw), "first conditional destination");
	mu_assert_notnull(op.access, "all CAS2 accesses");
	mu_assert_eq(rz_list_length(op.access), 6, "two triples");
	mu_assert_true(m68k_value_reg(rz_list_get_n(op.access, 1), "d1", rw), "second compare register");
	mu_assert_true(m68k_value_reg(rz_list_get_n(op.access, 3), "d3", RZ_ANALYSIS_ACC_R), "second update register");
	mu_assert_true(m68k_value_mem(rz_list_get_n(op.access, 5), "a1", 2, rw), "second conditional destination");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "02d00800"), "CHK2.W (A0),D0");
	mu_assert_true(m68k_value_mem(op.src[0], "a0", 4, RZ_ANALYSIS_ACC_R), "two consecutive bounds");
	mu_assert_true(m68k_value_reg(op.src[1], "d0", RZ_ANALYSIS_ACC_R), "checked register");
	mu_assert_null(op.dst, "bounds check has no data result");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "85490005"), "PACK -(A1),-(A2),#5");
	mu_assert_true(m68k_value_mem(op.src[0], "a1", 2, RZ_ANALYSIS_ACC_R), "unpacked bytes");
	mu_assert_notnull(op.src[1], "adjustment");
	mu_assert_eq(op.src[1]->imm, 5, "adjustment is a source");
	mu_assert_true(m68k_value_mem(op.dst, "a2", 1, RZ_ANALYSIS_ACC_W), "packed byte");
#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
	mu_assert_true(m68k_opex_field(&op, 0, "type", "\"mem\""), "predecrement source in OPEX");
	mu_assert_true(m68k_opex_field(&op, 1, "base_reg", "\"a2\""), "predecrement destination in OPEX");
#endif
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "85890005"), "UNPK -(A1),-(A2),#5");
	mu_assert_true(m68k_value_mem(op.src[0], "a1", 1, RZ_ANALYSIS_ACC_R), "packed byte");
	mu_assert_true(m68k_value_mem(op.dst, "a2", 2, RZ_ANALYSIS_ACC_W), "unpacked bytes");
	rz_analysis_op_fini(&op);

	// Each byte predecrements A7 by two, including the second operand.
	mu_assert_true(m68k_decode(core, &op, "8f4f0000"), "PACK -(A7),-(A7),#0");
	mu_assert_true(m68k_value_mem(op.src[0], "a7", 2, RZ_ANALYSIS_ACC_R), "two source bytes on the stack");
	mu_assert_eq(op.src[0]->delta, -4, "two stack byte decrements");
	mu_assert_true(m68k_value_mem(op.dst, "a7", 1, RZ_ANALYSIS_ACC_W), "packed stack byte");
	mu_assert_eq(op.dst->delta, -6, "destination follows both source decrements");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "8f8f0000"), "UNPK -(A7),-(A7),#0");
	mu_assert_true(m68k_value_mem(op.src[0], "a7", 1, RZ_ANALYSIS_ACC_R), "packed stack byte");
	mu_assert_eq(op.src[0]->delta, -2, "one stack byte decrement");
	mu_assert_true(m68k_value_mem(op.dst, "a7", 2, RZ_ANALYSIS_ACC_W), "unpacked stack bytes");
	mu_assert_eq(op.dst->delta, -6, "destination follows the source decrement");
	rz_analysis_op_fini(&op);
	rz_core_free(core);
	mu_end;
}

static bool test_m68k_system_operands(void) {
	RzCore *core = m68k_core_new("68000");
	mu_assert_notnull(core, "M68K core");
	RzAnalysisOp op;
	mu_assert_true(m68k_decode(core, &op, "4e722700"), "STOP #0x2700");
	mu_assert_true(op.eob, "STOP suspends instruction execution");
	mu_assert_notnull(op.src[0], "new status");
	mu_assert_eq(op.src[0]->imm, 0x2700, "status immediate");
	mu_assert_true(m68k_value_reg(op.dst, "sr", RZ_ANALYSIS_ACC_W), "STOP writes SR");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "4e70"), "RESET");
	mu_assert_false(op.eob, "peripheral reset continues execution");
	rz_analysis_op_fini(&op);

#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
	mu_assert_true(rz_core_arch_configure(core, "m68k", 32, "68040", NULL, NULL), "68040");
	mu_assert_true(m68k_decode(core, &op, "f488"), "CINVL IC,(A0)");
	mu_assert_eq(op.direction, RZ_ANALYSIS_OP_DIR_REF, "cache line address");
	mu_assert_true(m68k_value_mem(op.src[1], "a0", 0, RZ_ANALYSIS_ACC_R), "address only");
	mu_assert_null(op.dst, "no data transfer");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "f568"), "PTESTR (A0)");
	mu_assert_eq(op.direction, RZ_ANALYSIS_OP_DIR_REF, "translation test");
	mu_assert_true(m68k_value_reg(op.dst, "mmusr", RZ_ANALYSIS_ACC_W), "translation status");
	rz_analysis_op_fini(&op);

	mu_assert_true(rz_core_arch_configure(core, "m68k", 32, "68060", NULL, NULL), "68060");
	mu_assert_true(m68k_decode(core, &op, "f5c8"), "PLPAR (A0)");
	mu_assert_true(m68k_value_reg(op.src[0], "a0", RZ_ANALYSIS_ACC_R), "logical address");
	mu_assert_true(m68k_value_reg(op.dst, "a0", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W), "physical address");
	mu_assert_eq(op.refptr, 0, "PLPAR does not read the addressed data");
	rz_analysis_op_fini(&op);

	mu_assert_true(rz_core_arch_configure(core, "m68k", 32, "cfv1", NULL, NULL), "ColdFire");
	mu_assert_true(m68k_decode(core, &op, "f428"), "INTOUCH (A0)");
	mu_assert_eq(op.family, RZ_ANALYSIS_OP_FAMILY_PRIV, "supervisor cache operation");
	mu_assert_eq(op.direction, RZ_ANALYSIS_OP_DIR_REF, "prefetch address");
	rz_analysis_op_fini(&op);
	mu_assert_true(m68k_decode(core, &op, "4acc"), "ColdFire PULSE");
	mu_assert_eq(op.family, RZ_ANALYSIS_OP_FAMILY_CPU, "user-mode status signal");
	rz_analysis_op_fini(&op);
#endif
	rz_core_free(core);
	mu_end;
}

static bool test_m68k_address_metadata(void) {
	RzCore *core = m68k_core_new("68020");
	mu_assert_notnull(core, "M68K core");
	RzAnalysisOp pcrel;
	mu_assert_true(m68k_decode(core, &pcrel, "203a0004"), "MOVE.L (d16,PC),D0");
	mu_assert_notnull(pcrel.src[0], "PC-relative memory source");
	mu_assert_true(pcrel.src[0]->absolute, "resolved PC-relative address");
	mu_assert_eq(pcrel.src[0]->base, 0x106, "displacement relative to the extension word");
	mu_assert_eq(pcrel.src[0]->delta, 0, "displacement already included");
	mu_assert_null(pcrel.src[0]->reg, "do not add PC twice");
	rz_analysis_op_fini(&pcrel);
	const char *hex[] = { "20380000", "20387fff", "20388000", "2038fffc", "203912345678" };
	const ut32 address[] = { 0, 0x7fff, 0xffff8000, 0xfffffffc, 0x12345678 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(hex); i++) {
		RzAnalysisOp op;
		mu_assert_true(m68k_decode(core, &op, hex[i]), "absolute MOVE");
		mu_assert_notnull(op.src[0], "absolute memory source");
		mu_assert_true(op.src[0]->absolute, "absolute address");
		mu_assert_eq(op.src[0]->base, address[i], "absolute address value");
		mu_assert_eq(op.src[0]->delta, 0, "absolute address is not counted twice");
		mu_assert_eq(op.src[0]->memref, 4, "absolute memory width");
#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
		char expected[16];
		snprintf(expected, sizeof(expected), "%" PFMT32u, address[i]);
		mu_assert_true(m68k_opex_field(&op, 0, "address", expected), "absolute address in OPEX");
#endif
		rz_analysis_op_fini(&op);
	}
	const char *jumps[] = { "4ef8fffc", "4eb8fffc" }; /* JMP/JSR absolute short */
	for (size_t i = 0; i < RZ_ARRAY_SIZE(jumps); i++) {
		RzAnalysisOp op;
		mu_assert_true(m68k_decode(core, &op, jumps[i]), "absolute-short jump/call");
		mu_assert_eq(op.jump, 0xfffffffc, "analysis jump target is sign-extended");
		rz_analysis_op_fini(&op);
		m68k_reset(core, 0, 0, 0x2010);
		mu_assert_true(m68k_step(core, jumps[i]), "absolute-short jump/call executes");
		mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "pc"), 0xfffffffc, "analysis agrees with execution");
	}
#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
	const char *indexed[] = { "20300122fff0ffe0", "20300133fffffff0ffffffe0" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(indexed); i++) {
		RzAnalysisOp op;
		mu_assert_true(m68k_decode(core, &op, indexed[i]), "full-format preindexed MOVE");
		mu_assert_true(m68k_value_mem(op.src[0], "a0", 4, RZ_ANALYSIS_ACC_R), "indexed memory source");
		mu_assert_true(m68k_opex_field(&op, 0, "in_disp", "-16"), "signed base displacement");
		mu_assert_true(m68k_opex_field(&op, 0, "out_disp", "-32"), "signed outer displacement");
		/* Capstone's displacement-size metadata uses 0 for word, 1 for long. */
		mu_assert_true(m68k_opex_field(&op, 0, "in_disp_size", i ? "1" : "0"), "base displacement size");
		mu_assert_true(m68k_opex_field(&op, 0, "out_disp_size", i ? "1" : "0"), "outer displacement size");
		rz_analysis_op_fini(&op);
	}
#endif
	rz_core_free(core);
	mu_end;
}

/* M68000PRM 2.2.11–15. The PC belongs to the EA extension, even when
 * preceded by an immediate, register mask or instruction extension. */
static bool test_m68k_pc_relative_ea(void) {
	RzCore *core = m68k_core_new("68020");
	mu_assert_notnull(core, "M68K core");
	RzAnalysisOp op;
	mu_assert_true(m68k_decode(core, &op, "0cba123456787ffc"), "CMPI.L immediate before EA");
#ifdef RZ_CAPSTONE_HAS_M68K_PC_OFFSET
	mu_assert_true(m68k_opex_field(&op, 1, "pc_offset", "6"), "EA follows long immediate");
#endif
	mu_assert_true(m68k_opex_field(&op, 1, "disp", "32764"), "unbiased displacement");
	mu_assert_notnull(op.src[1], "CMPI memory source");
	mu_assert_eq(op.src[1]->base, 0x8102, "positive displacement does not wrap at 16 bits");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "4cfa00037ffe"), "MOVEM.L register mask before EA");
#ifdef RZ_CAPSTONE_HAS_M68K_PC_OFFSET
	mu_assert_true(m68k_opex_field(&op, 0, "pc_offset", "4"), "EA follows register mask");
#endif
	mu_assert_notnull(op.src[0], "MOVEM memory source");
	mu_assert_eq(op.src[0]->base, 0x8102, "MOVEM address");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "4cfa00040004"), "MOVEM.L equal mask and d16");
	mu_assert_notnull(op.src[0], "MOVEM memory source");
	mu_assert_eq(op.src[0]->base, 0x108, "register mask is not the extension word");
	mu_assert_true(m68k_opex_field(&op, 0, "address", "264"), "MOVEM OPEX address");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "083a00057ffe"), "BTST after an immediate");
	mu_assert_true(m68k_opex_field(&op, 1, "disp", "32766"), "BTST raw d16");
	mu_assert_true(m68k_opex_field(&op, 1, "address", "33026"), "BTST OPEX address");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "4cfb00ff0000"), "MOVEM.L brief index, zero d8");
	mu_assert_notnull(op.src[0], "MOVEM indexed source");
	mu_assert_eq(op.src[0]->base, 0x104, "index word follows the register mask");
	mu_assert_notnull(op.src[0]->regdelta, "MOVEM index");
	mu_assert_streq(op.src[0]->regdelta->name, "d0", "MOVEM D0.W");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "0cbb1234567801e00010"), "CMPI.L with ZPC");
	mu_assert_notnull(op.src[1], "suppressed PC operand");
	mu_assert_eq(op.src[1]->base, 0x10, "no adjustment for the long immediate");
	mu_assert_true(m68k_opex_field(&op, 1, "in_disp", "16"), "raw base displacement");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "47fb01a01234"), "LEA with suppressed PC");
#ifdef RZ_CAPSTONE_HAS_M68K_PC_OFFSET
	mu_assert_true(m68k_opex_field(&op, 0, "pc_offset", "0"), "ZPC contributes zero");
#endif
	mu_assert_notnull(op.src[0], "indexed source");
	mu_assert_false(op.src[0]->absolute, "index register still needed");
	mu_assert_eq(op.src[0]->base, 0x1234, "only the base displacement is constant");
	mu_assert_notnull(op.src[0]->regdelta, "index register");
	mu_assert_streq(op.src[0]->regdelta->name, "d0", "word index");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "4efb01600010"), "JMP with suppressed index");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_JMP, "known jump target");
	mu_assert_eq(op.jump, 0x112, "jump relative to the first extension word");
	rz_analysis_op_fini(&op);
	mu_assert_true(m68k_decode(core, &op, "4efb01e10010"), "memory indirect JMP");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_IJMP, "dereference still needed");
	mu_assert_eq(op.jump, UT64_MAX, "no invented direct jump");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "4ef001e01234"), "JMP without base or index");
	mu_assert_eq(op.jump, 0x1234, "the base displacement is the jump target");
	rz_analysis_op_fini(&op);
	mu_assert_true(m68k_decode(core, &op, "4ef001e0fffc"), "negative suppressed EA");
	mu_assert_eq(op.jump, 0xfffffffc, "word base displacement is sign-extended");
	rz_analysis_op_fini(&op);

	mu_assert_true(m68k_decode(core, &op, "0830000501e0fffc"), "BTST without base or index");
	mu_assert_eq(op.ptr, 0xfffffffc, "negative absolute displacement");
	mu_assert_notnull(op.src[1], "absolute byte source");
	mu_assert_true(op.src[1]->absolute, "fully suppressed address");
	mu_assert_eq(op.src[1]->base, 0xfffffffc, "VAL agrees with BASIC");
	rz_analysis_op_fini(&op);

	// Execute the equal-word and suppressed-PC cases through the IL VM too.
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	const ut8 data[] = { 0x12, 0x34, 0x56, 0x78 };
	m68k_reset(core, 0, 0, 0x2000);
	mu_assert_true(rz_io_write_at(core->io, 0x108, data, sizeof(data)), "MOVEM data");
	mu_assert_true(m68k_step(core, "4cfa00040004"), "MOVEM.L (4,PC),D2");
	mu_assert_eq(rz_reg_getv(reg, "d2"), 0x12345678, "MOVEM reads from the EA word + 4");
	m68k_reset(core, 0, 0, 0x2000);
	mu_assert_true(rz_io_write_at(core->io, 0x10, data, sizeof(data)), "CMPI data");
	mu_assert_true(m68k_step(core, "0cbb1234567801e00010"), "CMPI.L with ZPC");
	mu_assert_true(rz_reg_getv(reg, "sr") & 4, "ZPC reads the matching longword");

	rz_core_free(core);
	mu_end;
}

/* Without the extended and packed FP operand formats, FPU instructions
 * are not lifted. */
#ifdef RZ_CAPSTONE_HAS_M68K_FP_FORMATS
static bool m68k_fp_load_pair(RzCore *core, ut16 exp0, ut64 mant0, ut16 exp1, ut64 mant1) {
	rz_return_val_if_fail(core, false);
	ut8 data[24] = { 0 };
	rz_write_be16(data, exp0);
	rz_write_be64(data + 4, mant0);
	rz_write_be16(data + 12, exp1);
	rz_write_be64(data + 16, mant1);
	m68k_reset(core, 0, 0, 0x2010);
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	rz_reg_setv(reg, "fpcr", 0);
	rz_reg_setv(reg, "fpsr", 0);
	return rz_io_write_at(core->io, 0x400, data, sizeof(data)) && m68k_step(core, "f210d0c0");
}

static bool m68k_fp_matches(RzCore *core, const char *name, ut16 exp, ut64 mant) {
	rz_return_val_if_fail(core && name, false);
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	RzRegItem *item = rz_reg_get(reg, name, RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "FP register");
	RzBitVector *value = rz_reg_get_bv(reg, item);
	mu_assert_notnull(value, "FP register bits");
	bool matches = rz_bv_len(value) == 80;
	for (ut32 bit = 0; matches && bit < 80; bit++) {
		matches = rz_bv_get(value, bit) == (bool)((bit < 64 ? mant >> bit : exp >> (bit - 64)) & 1);
	}
	if (!matches) {
		char *actual = rz_bv_as_hex_string(value, true);
		fprintf(stderr, "%s: expected 0x%04x%016" PFMT64x ", got %s\n", name, exp, mant, actual);
		free(actual);
	}
	rz_bv_free(value);
	return matches;
}

static bool test_m68k_fpu_single_data_register(void) {
	RzCore *core = m68k_core_new("68040");
	mu_assert_notnull(core, "M68K core");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	const struct {
		ut32 single;
		ut16 exp;
		ut64 mant;
	} cases[] = {
		{ 0x3fc00000, 0x3fff, 0xc000000000000000ULL }, /* 1.5, not an integer conversion */
		{ 0x80000000, 0x8000, 0 },
		{ 0x00000001, 0x3f6a, 0x8000000000000000ULL }, /* smallest single subnormal */
		{ 0x7f800000, 0x7fff, 0x8000000000000000ULL },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		m68k_reset(core, cases[i].single, 0, 0x2010);
		rz_reg_setv(reg, "fpcr", 0);
		mu_assert_true(m68k_step(core, "f2004400"), "FMOVE.S D0,FP0 executes");
		mu_assert_true(m68k_fp_matches(core, "fp0", cases[i].exp, cases[i].mant), "single register source keeps IEEE bits");
		mu_assert_eq(rz_reg_getv(reg, "d0"), cases[i].single, "D0 is preserved");
		mu_assert_eq(rz_reg_getv(reg, "pc"), 0x104, "single register instruction is not illegal");
	}
	mu_assert_true(m68k_fp_load_pair(core, 0xc000, 0x9000000000000000ULL, 0, 0), "load -2.25");
	rz_reg_setv(reg, "d2", 0x3fc00000);
	mu_assert_true(m68k_step(core, "f2024422"), "FADD.S D2,FP0 executes");
	mu_assert_true(m68k_fp_matches(core, "fp0", 0xbffe, 0xc000000000000000ULL), "-2.25 + 1.5 = -0.75");
	const struct {
		ut8 bytes[6];
		int size;
	} invalid[] = {
		{ { 0xf2, 0x00, 0x48, 0x00 }, 4 }, /* FMOVE.X D0,FP0 */
		{ { 0xf2, 0x00, 0x54, 0x00 }, 4 }, /* FMOVE.D D0,FP0 */
		{ { 0xf2, 0x00, 0x74, 0x00 }, 4 }, /* FMOVE.D FP0,D0 */
		{ { 0xf2, 0x08, 0x60, 0x00 }, 4 }, /* FMOVE.L FP0,A0 */
		{ { 0xf2, 0x3a, 0x74, 0x00, 0x00, 0x3e }, 6 }, /* FMOVE.D FP0,disp(PC) */
		{ { 0xf2, 0x3a, 0x6c, 0x11, 0x00, 0x3e }, 6 }, /* FMOVE.P FP0,disp(PC) */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(invalid); i++) {
		RzAnalysisOp op;
		rz_analysis_op_init(&op);
		int size = rz_analysis_op(core->analysis, &op, 0x100, invalid[i].bytes,
			invalid[i].size, RZ_ANALYSIS_OP_MASK_IL);
#ifdef RZ_CAPSTONE_HAS_M68K_PC_OFFSET
		mu_assert_eq(size, 2, "invalid FMOVE consumes one opcode word");
		mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_ILL, "invalid FMOVE rejected by decoder");
#else
		mu_assert_eq(size, invalid[i].size, "decode invalid FMOVE operand");
#endif
		mu_assert_notnull(op.il_op, "illegal instruction effect");
		RzStrBuf text;
		rz_strbuf_init(&text);
		rz_il_op_effect_stringify(op.il_op, &text, false);
		bool illegal = strstr(rz_strbuf_get(&text), "m68k_illegal") != NULL;
		rz_strbuf_fini(&text);
		rz_analysis_op_fini(&op);
		mu_assert_true(illegal, "reject illegal FMOVE addressing mode or operand size");
	}
#ifdef RZ_CAPSTONE_HAS_M68K_PC_OFFSET
	// A missing extension is not an illegal operand.
	const ut8 truncated[] = { 0xf2, 0x3c, 0x48, 0x00 };
	RzAnalysisOp short_op;
	rz_analysis_op_init(&short_op);
	rz_analysis_op(core->analysis, &short_op, 0x100, truncated, sizeof(truncated),
		RZ_ANALYSIS_OP_MASK_IL);
	mu_assert_null(short_op.il_op, "no fabricated trap for a truncated FMOVE.X immediate");
	rz_analysis_op_fini(&short_op);
#endif
	rz_core_free(core);
	mu_end;
}

static bool test_m68k_fpu_binary_rounding(void) {
	/* Exact rational results lie just below/above 1 + 2^-precision, within
	 * half an FP80 ulp. RNE-to-FP80 therefore erases the side of the midpoint.
	 * Opcodes are ADD, SUB, MUL, DIV. Check signs, all rounding modes, and
	 * both FPCR precision and explicit FS/FD instructions. */
	const struct {
		ut8 precision, operation;
		bool above;
		ut16 exp0;
		ut64 mant0;
		ut16 exp1;
		ut64 mant1;
	} cases[] = {
		{ 24, 0, false, 0x3fff, 0x8000008000000000ULL, 0xbfbe, 0x8000000000000000ULL },
		{ 24, 0, true, 0x3fff, 0x8000008000000000ULL, 0x3fbe, 0x8000000000000000ULL },
		{ 24, 1, false, 0x3fff, 0x8000008000000000ULL, 0x3fbe, 0x8000000000000000ULL },
		{ 24, 1, true, 0x3fff, 0x8000008000000000ULL, 0xbfbe, 0x8000000000000000ULL },
		{ 24, 2, false, 0x3fff, 0x9000000000000000ULL, 0x3ffe, 0xe38e39c71c71c71cULL },
		{ 24, 2, true, 0x3fff, 0x9000000000000000ULL, 0x3ffe, 0xe38e39c71c71c71dULL },
		{ 24, 3, false, 0x3fff, 0x900123d568acf134ULL, 0x3fff, 0x900123456789abcdULL },
		{ 24, 3, true, 0x3fff, 0x900123d568acf135ULL, 0x3fff, 0x900123456789abcdULL },
		{ 53, 0, false, 0x3fff, 0x8000000000000400ULL, 0xbfbe, 0x8000000000000000ULL },
		{ 53, 0, true, 0x3fff, 0x8000000000000400ULL, 0x3fbe, 0x8000000000000000ULL },
		{ 53, 1, false, 0x3fff, 0x8000000000000400ULL, 0x3fbe, 0x8000000000000000ULL },
		{ 53, 1, true, 0x3fff, 0x8000000000000400ULL, 0xbfbe, 0x8000000000000000ULL },
		{ 53, 2, false, 0x3fff, 0x9000000000000000ULL, 0x3ffe, 0xe38e38e38e38eaaaULL },
		{ 53, 2, true, 0x3fff, 0x9000000000000000ULL, 0x3ffe, 0xe38e38e38e38eaabULL },
		{ 53, 3, false, 0x3fff, 0x900123456789b04dULL, 0x3fff, 0x900123456789abcdULL },
		{ 53, 3, true, 0x3fff, 0x900eca8641fdbdeaULL, 0x3fff, 0x900eca8641fdb969ULL },
	};
	const ut8 opcodes[][4] = { { 0x22, 0x28, 0x23, 0x20 }, { 0x62, 0x68, 0x63, 0x60 }, { 0x66, 0x6c, 0x67, 0x64 } };
	RzCore *core = m68k_core_new("68040");
	mu_assert_notnull(core, "M68K core");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		for (ut32 sign = 0; sign < 2; sign++) {
			for (ut32 mode = 0; mode < 4; mode++) {
				for (ut32 explicit_precision = 0; explicit_precision < 2; explicit_precision++) {
					ut32 prec = cases[i].precision == 24 ? 1 : 2;
					ut16 exp0 = cases[i].exp0 ^ (sign << 15);
					ut16 exp1 = cases[i].exp1 ^ (cases[i].operation < 2 ? sign << 15 : 0);
					mu_assert_true(m68k_fp_load_pair(core, exp0, cases[i].mant0, exp1, cases[i].mant1), "load exact FP80 operands");
					rz_reg_setv(reg, "fpcr", (explicit_precision ? 0 : prec << 6) | mode << 4);
					char hex[9];
					snprintf(hex, sizeof(hex), "f20004%02x", opcodes[explicit_precision ? prec : 0][cases[i].operation]);
					mu_assert_true(m68k_step(core, hex), "binary FPU operation executes");
					bool up = mode == 0 ? cases[i].above : mode == (sign ? 2 : 3);
					ut64 expected = 0x8000000000000000ULL | (up ? 1ULL << (64 - cases[i].precision) : 0);
					mu_assert_true(m68k_fp_matches(core, "fp0", 0x3fff | sign << 15, expected), "round exact result once at selected precision");
					mu_assert_eq(rz_reg_getv(reg, "fpsr") & 0x208, 0x208, "inexact result sets INEX2 and accrued INEX");
				}
			}
		}
	}
	for (ut32 mode = 0; mode < 4; mode++) {
		mu_assert_true(m68k_fp_load_pair(core, 0x3fff, 0x8000000000000000ULL, 0xbfff, 0x8000000000000000ULL), "load cancellation operands");
		rz_reg_setv(reg, "fpcr", 0x40 | mode << 4);
		mu_assert_true(m68k_step(core, "f2000422"), "exact cancellation");
		mu_assert_true(m68k_fp_matches(core, "fp0", mode == 2 ? 0x8000 : 0, 0), "rounding mode determines sign of exact zero");
		mu_assert_eq(rz_reg_getv(reg, "fpsr") & 0x208, 0, "exact cancellation is not inexact");
	}
	/* Halfway to the smallest subnormal, and halfway from the largest
	 * finite value to overflow. Keep the side of these midpoints too. */
	for (ut32 prec = 1; prec <= 2; prec++) {
		ut32 precision = prec == 1 ? 24 : 53;
		for (ut32 overflow = 0; overflow < 2; overflow++) {
			ut16 exp = overflow ? (prec == 1 ? 0x407e : 0x43fe) : (prec == 1 ? 0x3f69 : 0x3bcc);
			ut64 mant = overflow ? UT64_MAX << (63 - precision) : 0x8000000000000000ULL;
			for (ut32 above = 0; above < 2; above++) {
				for (ut32 sign = 0; sign < 2; sign++) {
					for (ut32 mode = 0; mode < 4; mode++) {
						mu_assert_true(m68k_fp_load_pair(core, exp | sign << 15, mant,
								       (exp - 65) | ((sign ^ !above) << 15), 0x8000000000000000ULL),
							"load exponent boundary operands");
						rz_reg_setv(reg, "fpcr", prec << 6 | mode << 4);
						mu_assert_true(m68k_step(core, "f2000422"), "add at target exponent boundary");
						bool up = mode == 0 ? above : mode == (sign ? 2 : 3);
						ut16 expected_exp = overflow ? (up ? 0x7fff : exp) : (up ? exp + 1 : 0);
						ut64 expected_mant = overflow ? (up ? 0x8000000000000000ULL : UT64_MAX << (64 - precision)) : (up ? 0x8000000000000000ULL : 0);
						mu_assert_true(m68k_fp_matches(core, "fp0", expected_exp | sign << 15, expected_mant), "round once at underflow/overflow boundary");
					}
				}
			}
		}
	}
	rz_core_free(core);
	mu_end;
}

static bool test_m68k_fpu_nan_payload(void) {
	const ut64 finite = 0x8000000000000000ULL;
	const ut64 nan0 = 0xc123456789abcdefULL, nan1 = 0xc23456789abcdef1ULL;
	const struct {
		ut16 exp0, exp1;
		ut64 mant0, mant1;
		bool src_nan, snan;
	} cases[] = {
		{ 0x7fff, 0x3fff, nan0, finite, false, false },
		{ 0x3fff, 0xffff, finite, nan1, true, false },
		{ 0xffff, 0x7fff, nan0, nan1, false, false },
		{ 0xffff, 0x7fff, nan0, nan1 & ~0x4000000000000000ULL, false, true },
		{ 0x7fff, 0xffff, nan0 & ~0x4000000000000000ULL, nan1, false, true },
		{ 0x3fff, 0xffff, finite, nan1 & ~0x4000000000000000ULL, true, true },
	};
	const char *opcodes[] = { "f2000422", "f2000428", "f2000423", "f2000420", "f2000421", "f2000425" };
	RzCore *core = m68k_core_new("68040");
	mu_assert_notnull(core, "M68K core");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		for (size_t op = 0; op < RZ_ARRAY_SIZE(opcodes); op++) {
			for (ut32 prec = 0; prec < 3; prec++) {
				mu_assert_true(m68k_fp_load_pair(core, cases[i].exp0, cases[i].mant0, cases[i].exp1, cases[i].mant1), "FMOVEM loads original NaN bits");
				rz_reg_setv(reg, "fpcr", prec << 6);
				mu_assert_true(m68k_step(core, opcodes[op]), "arithmetic with NaN executes");
				ut16 exp = cases[i].src_nan ? cases[i].exp1 : cases[i].exp0;
				ut64 mant = (cases[i].src_nan ? cases[i].mant1 : cases[i].mant0) | 0x4000000000000000ULL;
				mu_assert_true(m68k_fp_matches(core, "fp0", exp, mant), "propagate selected NaN sign and payload, quieting SNAN");
				mu_assert_eq(rz_reg_getv(reg, "fpsr") & 0x01004080, 0x01000000 | (cases[i].snan ? 0x4080 : 0), "NaN condition and signaling exception");
			}
		}
	}
	mu_assert_true(m68k_fp_load_pair(core, 0x3fff, finite, 0, 0), "load finite destination");
	rz_reg_setv(reg, "d2", 0xff812345);
	mu_assert_true(m68k_step(core, "f2024422"), "single SNAN data-register source");
	mu_assert_true(m68k_fp_matches(core, "fp0", 0xffff, 0xc123450000000000ULL), "single payload widens and quiets without canonicalizing");
	mu_assert_eq(rz_reg_getv(reg, "fpsr") & 0x4080, 0x4080, "single SNAN is detected before widening");
	mu_assert_true(m68k_fp_load_pair(core, 0x3fff, finite, 0, 0), "load finite destination for double source");
	ut8 double_nan[8];
	rz_write_be64(double_nan, 0xfff0123456789abcULL);
	mu_assert_true(rz_io_write_at(core->io, 0x400, double_nan, sizeof(double_nan)), "store double SNAN");
	mu_assert_true(m68k_step(core, "f2105422"), "double SNAN memory source");
	mu_assert_true(m68k_fp_matches(core, "fp0", 0xffff, 0xc091a2b3c4d5e000ULL), "double payload widens and quiets without canonicalizing");
	mu_assert_eq(rz_reg_getv(reg, "fpsr") & 0x4080, 0x4080, "double SNAN is detected before widening");
	rz_core_free(core);
	mu_end;
}

#endif

int all_tests(void) {
	mu_run_test(test_m68k_hidden_fpu_destination);
#ifdef RZ_CAPSTONE_HAS_M68K_FP_FORMATS
	mu_run_test(test_m68k_fp_formats);
#endif
	mu_run_test(test_m68k_bcc_conditions);
	mu_run_test(test_m68k_scc_conditions);
	mu_run_test(test_m68k_dbcc_conditions);
	mu_run_test(test_m68k_pmmu_branch_cpu);
	mu_run_test(test_m68k_branch_widths_and_calls);
	mu_run_test(test_m68k_integer_results_and_flags);
	mu_run_test(test_m68k_data_transfers);
#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
	mu_run_test(test_m68k_coldfire_profiles);
	mu_run_test(test_m68k_coldfire_acc_copy);
	mu_run_test(test_m68k_coldfire_values);
#endif
	mu_run_test(test_m68k_bit_operands);
	mu_run_test(test_m68k_conditional_and_packed_operands);
	mu_run_test(test_m68k_system_operands);
	mu_run_test(test_m68k_address_metadata);
	mu_run_test(test_m68k_pc_relative_ea);
#ifdef RZ_CAPSTONE_HAS_M68K_FP_FORMATS
	mu_run_test(test_m68k_fpu_single_data_register);
	mu_run_test(test_m68k_fpu_binary_rounding);
	mu_run_test(test_m68k_fpu_nan_payload);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
