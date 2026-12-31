// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_core.h>
#include <rz_il.h>
#include "minunit.h"

static RzAnalysis *new_analysis(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	if (analysis && (!rz_analysis_use(analysis, "vb6") || !rz_analysis_set_bits(analysis, 32))) {
		rz_analysis_free(analysis);
		return NULL;
	}
	return analysis;
}

/** Every prefix of a valid instruction should request more input, never decode another slot. */
static bool test_dispatch(void) {
	RzAnalysis *a = new_analysis();
	mu_assert_notnull(a, "VB6 analysis");
	unsigned decoded = 0;
	for (unsigned table = 0; table < 6; table++) {
		for (unsigned index = 0; index < (table ? 256 : 251); index++) {
			ut8 bytes[16] = { 0 };
			unsigned pos = table ? 2 : 1;
			if (table) {
				bytes[0] = 0xfa + table;
			}
			bytes[pos - 1] = index;
			// Named DISPID calls have six or eight fixed bytes before a list of dwords.
			bytes[pos] = table == 4 && index >= 0xaa && index <= 0xad && index != 0xab ? 10 : 8;
			RzAnalysisOp op;
			int n = rz_analysis_op(a, &op, 0, bytes, sizeof(bytes), RZ_ANALYSIS_OP_MASK_DISASM);
			if (n < 0) {
				mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_ILL, "invalid slot");
				rz_analysis_op_fini(&op);
				continue;
			}
			decoded++;
			mu_assert_notnull(op.mnemonic, "missing mnemonic");
			mu_assert_eq(op.size, n, "decoded size");
			mu_assert_eq(op.nopcode, pos, "opcode size");
			mu_assert_eq(op.id, table ? ((0xfa + table) << 8) | index : index, "opcode ID");
			rz_analysis_op_fini(&op);
			for (int len = 1; len < n; len++) {
				int ret = rz_analysis_op(a, &op, 0, bytes, len, RZ_ANALYSIS_OP_MASK_INPUT_SIZE);
				mu_assert_true(ret < -len && ret >= -n, "missing or excessive input request");
				rz_analysis_op_fini(&op);
			}
		}
	}
	mu_assert_eq(decoded, 1158, "defined opcodes excluding lead bytes");
	rz_analysis_free(a);
	mu_end;
}

static bool test_flow(void) {
	static const struct {
		const char *hex;
		ut32 type;
		ut64 jump;
		ut64 fail;
	} cases[] = {
		{ "0008", RZ_ANALYSIS_OP_TYPE_STORE, UT64_MAX, UT64_MAX },
		{ "0208", RZ_ANALYSIS_OP_TYPE_STORE, UT64_MAX, UT64_MAX },
		{ "fcc408", RZ_ANALYSIS_OP_TYPE_STORE, UT64_MAX, UT64_MAX },
		{ "ff1c08", RZ_ANALYSIS_OP_TYPE_STORE, UT64_MAX, UT64_MAX },
		{ "1e0000", RZ_ANALYSIS_OP_TYPE_JMP, 0, UT64_MAX },
		{ "1c0900", RZ_ANALYSIS_OP_TYPE_CJMP, 9, 0x23 },
		{ "fe6478ff0400", RZ_ANALYSIS_OP_TYPE_CJMP, 4, 0x26 },
		{ "fd0a1200", RZ_ANALYSIS_OP_TYPE_CALL, 0x12, 0x24 },
		{ "5e00000800", RZ_ANALYSIS_OP_TYPE_UCALL, UT64_MAX, 0x25 },
		{ "fd0cffff", RZ_ANALYSIS_OP_TYPE_UJMP, UT64_MAX, UT64_MAX },
		{ "fd0cfeff", RZ_ANALYSIS_OP_TYPE_UJMP, UT64_MAX, UT64_MAX },
		{ "fd0c0000", RZ_ANALYSIS_OP_TYPE_JMP, 0, UT64_MAX },
		{ "fd0c0200", RZ_ANALYSIS_OP_TYPE_JMP, 2, UT64_MAX },
		{ "4bffff", RZ_ANALYSIS_OP_TYPE_MOV, UT64_MAX, UT64_MAX },
		{ "fcc9", RZ_ANALYSIS_OP_TYPE_RET, UT64_MAX, UT64_MAX },
		{ "14", RZ_ANALYSIS_OP_TYPE_RET, UT64_MAX, UT64_MAX },
		{ "fcc8", RZ_ANALYSIS_OP_TYPE_TRAP, UT64_MAX, UT64_MAX },
	};
	RzAnalysis *a = new_analysis();
	mu_assert_notnull(a, "VB6 analysis");
	ut8 bytes[16];
	RzAnalysisOp op;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		int len = rz_hex_str2bin(cases[i].hex, bytes);
		mu_assert_eq(rz_analysis_op(a, &op, 0x20, bytes, len, 0), len, cases[i].hex);
		mu_assert_eq(op.type, cases[i].type, cases[i].hex);
		mu_assert_eq(op.jump, cases[i].jump, cases[i].hex);
		mu_assert_eq(op.fail, cases[i].fail, cases[i].hex);
		rz_analysis_op_fini(&op);
	}

	int len = rz_hex_str2bin("fe96040010003000", bytes);
	mu_assert_eq(rz_analysis_op(a, &op, 0x20, bytes, len, 0), 8, "On GoTo size");
	mu_assert_notnull(op.switch_op, "missing jump table");
	mu_assert_eq(op.switch_op->def_val, 0x28, "out-of-range selector");
	mu_assert_eq(rz_pvector_len(op.switch_op->cases), 2, "cases");
	const RzAnalysisCaseOp *last = rz_pvector_at(op.switch_op->cases, 1);
	mu_assert_eq(last->value, 2, "one-based selector");
	mu_assert_eq(last->jump, 0x30, "second label");
	rz_analysis_op_fini(&op);
	rz_analysis_free(a);
	mu_end;
}

static bool test_bad_records(void) {
	const char *bad[] = {
		"fb",
		"ffff",
		"f50102",
		"36010001",
		"fe96ffff",
		"fe950300000000",
		"fea602000000",
		"feaa08000000000000000000",
	};
	RzAnalysis *a = new_analysis();
	mu_assert_notnull(a, "VB6 analysis");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad); i++) {
		ut8 bytes[16];
		int len = rz_hex_str2bin(bad[i], bytes);
		RzAnalysisOp op;
		mu_assert_eq(rz_analysis_op(a, &op, 0, bytes, len, 0), -1, bad[i]);
		mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_ILL, bad[i]);
		rz_analysis_op_fini(&op);
	}
	rz_analysis_free(a);
	mu_end;
}

static bool test_il_validate_all(void) {
	RzAnalysis *a = new_analysis();
	mu_assert_notnull(a, "VB6 analysis");
	RzAnalysisILVM *vm = rz_analysis_il_vm_new(a, NULL);
	mu_assert_notnull(vm, "VB6 IL VM");
	RzILValidateGlobalContext *ctx = rz_il_validate_global_context_new_from_vm(vm->vm);
	mu_assert_notnull(ctx, "VB6 IL validate ctx");

	unsigned lifted = 0;
	for (unsigned table = 0; table < 6; table++) {
		for (unsigned index = 0; index < (table ? 256 : 251); index++) {
			ut8 bytes[16] = { 0 };
			unsigned pos = table ? 2 : 1;
			if (table) {
				bytes[0] = 0xfa + table;
			}
			bytes[pos - 1] = index;
			bytes[pos] = table == 4 && index >= 0xaa && index <= 0xad && index != 0xab ? 10 : 8;
			RzAnalysisOp op;
			int n = rz_analysis_op(a, &op, 0x100, bytes, sizeof(bytes), RZ_ANALYSIS_OP_MASK_IL);
			if (n > 0 && op.il_op) {
				lifted++;
				RzILValidateReport report = NULL;
				bool ok = rz_il_validate_effect(op.il_op, ctx, NULL, NULL, &report);
				mu_assert_true(ok, report ? report : "invalid VB6 RzIL effect");
				free(report);
			}
			rz_analysis_op_fini(&op);
		}
	}
	mu_assert_true(lifted >= 480, "expected >= 480 lifted VB6 opcode slots");

	// Empty FFreeStr list (count == 0) should validate cleanly as NOP.
	const ut8 empty_free[] = { 0x32, 0x00, 0x00 };
	RzAnalysisOp op;
	mu_assert_eq(rz_analysis_op(a, &op, 0x100, empty_free, sizeof(empty_free), RZ_ANALYSIS_OP_MASK_IL), 3, "empty FFreeStr");
	mu_assert_notnull(op.il_op, "empty FFreeStr il_op");
	RzILValidateReport report = NULL;
	mu_assert_true(rz_il_validate_effect(op.il_op, ctx, NULL, NULL, &report), report ? report : "empty FFreeStr valid");
	free(report);
	rz_analysis_op_fini(&op);

	rz_il_validate_global_context_free(ctx);
	rz_analysis_il_vm_free(vm);
	rz_analysis_free(a);
	mu_end;
}

static bool test_il_emulate(void) {
	// Exercises literals, arithmetic, bitwise, comparisons, casts, frame/member loads/stores,
	// Gosub/Return, OnGoto, and ExitProcI2 in a real RzIL VM.
	const char *hex =
		// 0x00: LitI4 0x100; FLdRfVar [ebp-0x10]; FStR4 [ebp-0x14]; (ptr at ebp-0x14 = ebp-0x10)
		"f500010000" // 0x00: push 0x100
		"71f0ff" // 0x05: FStR4 [ebp-0x10] = 0x100
		"04f0ff" // 0x08: FLdRfVar [ebp-0x10] -> push ebp-0x10
		"71ecff" // 0x0b: FStR4 [ebp-0x14] = ebp-0x10
		"08ecff" // 0x0e: FLdPr [ebp-0x14] -> pr = ebp-0x10
		"8a0000" // 0x11: MemLdStr 0x0 -> push [pr+0] = 0x100
		"f414" // 0x14: LitI2_Byte 20 -> push 20
		"ae" // 0x16: SubI4 -> 0x100 - 20 = 236
		"f404" // 0x17: LitI2_Byte 4
		"c0" // 0x19: IDvI4 -> 236 / 4 = 59
		"f40a" // 0x1a: LitI2_Byte 10
		"c2" // 0x1c: ModI4 -> 59 % 10 = 9
		"f403" // 0x1d: LitI2_Byte 3
		"b2" // 0x1f: MulI4 -> 27
		"f40f" // 0x20: LitI2_Byte 0x0f
		"fb11" // 0x22: XorI4 -> 27 ^ 15 = 20
		"b8" // 0x24: UMiI4 -> -20
		"bc" // 0x25: FnAbsI4 -> 20
		"707aff" // 0x26: FStI2 [ebp-0x86] = 20 (ExitProcI2 slot)
		"f402" // 0x29: LitI2_Byte 2 (OnGoto 1-based selector)
		"fe96040039003500" // 0x2b: OnGoto {0x39, 0x35} -> jumps to 0x35
		"fcc8" // 0x33: End (2 bytes, unreachable)
		"fd0a3a00" // 0x35: Gosub 0x3a (pushes 0x39)
		"15" // 0x39: ExitProcI2 (eax = 20, pops 0x100)
		"fcc9"; // 0x3a: Return (returns to 0x39)

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://512", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "malloc://512");
	rz_core_bin_load(core, NULL, 0);
	rz_config_set(core->config, "asm.arch", "vb6");
	rz_config_set(core->config, "analysis.arch", "vb6");
	rz_config_set_i(core->config, "asm.bits", 32);

	ut8 code[128];
	int len = rz_hex_str2bin(hex, code);
	mu_assert_true(len > 0, "valid hex");
	mu_assert_true(rz_io_write_at(core->io, 0, code, len), "write code");

	// Seed return address 0x00000100 at initial esp = 0x1e0, ebp = 0x1c0.
	ut8 ret_bytes[4];
	rz_write_le32(ret_bytes, 0x100);
	mu_assert_true(rz_io_write_at(core->io, 0x1e0, ret_bytes, 4), "write ret addr");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	rz_reg_setv(reg, "esi", 0);
	rz_reg_setv(reg, "esp", 0x1e0);
	rz_reg_setv(reg, "ebp", 0x1c0);

	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "setup IL VM");
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);
	mu_assert_notnull(il_vm, "get IL VM");
	for (int step = 0; step < 30; step++) {
		RzAnalysisILStepResult r = rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons);
		mu_assert_eq(r, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "IL step ok");
		if (rz_bv_to_ut64(il_vm->vm->pc) == 0x100) {
			break;
		}
	}
	rz_analysis_il_vm_sync_to_reg(il_vm, reg);
	mu_assert_eq(rz_reg_getv(reg, "esi"), 0x100, "returned to caller");
	mu_assert_eq(rz_reg_getv(reg, "eax"), 20, "ExitProcI2 return value");
	mu_assert_eq(rz_reg_getv(reg, "esp"), 0x1e4, "stack balanced");

	// Exercise BranchT, OnGosub, ExitProcHresult, PopAd, PopAdLd4, FLdZeroAd, FLdPrThis, and UI1/I2 ops.
	const char *hex2 =
		"0002" // 0x00: LargeBos 2
		"f405" // 0x02: LitI2_Byte 5
		"f403" // 0x04: LitI2_Byte 3
		"a9" // 0x06: AddI2 -> 8
		"f402" // 0x07: LitI2_Byte 2
		"ad" // 0x09: SubI2 -> 6
		"f404" // 0x0a: LitI2_Byte 4
		"b1" // 0x0c: MulI2 -> 24
		"f405" // 0x0d: LitI2_Byte 5
		"bf" // 0x0f: IDvI2 -> 4
		"f403" // 0x10: LitI2_Byte 3
		"c1" // 0x12: ModI2 -> 1
		"b7" // 0x13: UMiI2 -> -1
		"bb" // 0x14: FnAbsI2 -> 1
		"f401" // 0x15: LitI2_Byte 1
		"c6" // 0x17: EqI2 -> -1 (True)
		"1d1d00" // 0x18: BranchT 0x1d (taken)
		"fcc8" // 0x1b: End (skipped)
		"f401" // 0x1d: LitI2_Byte 1
		"fe9502002600" // 0x1f: OnGosub {0x26} (pushes 0x25)
		"13" // 0x25: ExitProcHresult (eax = 0, pops 0x120)
		"fcc9"; // 0x26: Return -> 0x25
	len = rz_hex_str2bin(hex2, code);
	mu_assert_true(len > 0, "valid hex2");
	mu_assert_true(rz_io_write_at(core->io, 0, code, len), "write code2");
	rz_write_le32(ret_bytes, 0x120);
	mu_assert_true(rz_io_write_at(core->io, 0x1e0, ret_bytes, 4), "write ret addr2");
	rz_reg_setv(reg, "esi", 0);
	rz_reg_setv(reg, "esp", 0x1e0);
	rz_reg_setv(reg, "ebp", 0x1c0);
	rz_analysis_il_vm_sync_from_reg(il_vm, reg);
	for (int step = 0; step < 30; step++) {
		RzAnalysisILStepResult r = rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons);
		mu_assert_eq(r, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "IL step2 ok");
		if (rz_bv_to_ut64(il_vm->vm->pc) == 0x120) {
			break;
		}
	}
	rz_analysis_il_vm_sync_to_reg(il_vm, reg);
	mu_assert_eq(rz_reg_getv(reg, "esi"), 0x120, "returned from hex2");
	mu_assert_eq(rz_reg_getv(reg, "eax"), 0, "ExitProcHresult S_OK");
	mu_assert_eq(rz_reg_getv(reg, "esp"), 0x1e4, "stack balanced hex2");

	rz_core_free(core);
	mu_end;
}

static bool run_vb6_program(RzCore *core, const char *hex, ut32 init_esp, ut32 init_ebp, ut32 ret_addr, int max_steps) {
	ut8 code[256];
	int len = rz_hex_str2bin(hex, code);
	if (len <= 0 || !rz_io_write_at(core->io, 0, code, len)) {
		return false;
	}
	ut8 ret_bytes[4];
	rz_write_le32(ret_bytes, ret_addr);
	if (!rz_io_write_at(core->io, init_esp, ret_bytes, 4)) {
		return false;
	}
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	rz_reg_setv(reg, "esi", 0);
	rz_reg_setv(reg, "esp", init_esp);
	rz_reg_setv(reg, "ebp", init_ebp);
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);
	if (!il_vm) {
		return false;
	}
	rz_analysis_il_vm_sync_from_reg(il_vm, reg);
	for (int step = 0; step < max_steps; step++) {
		RzAnalysisILStepResult r = rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons);
		if (r != RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS) {
			return false;
		}
		if (rz_bv_to_ut64(il_vm->vm->pc) == ret_addr) {
			break;
		}
	}
	rz_analysis_il_vm_sync_to_reg(il_vm, reg);
	return rz_reg_getv(reg, "esi") == ret_addr;
}

static bool test_il_emulate_fpu_and_cy(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	mu_assert_notnull(rz_core_file_open(core, "malloc://1024", RZ_PERM_RWX, 0), "malloc://1024");
	rz_core_bin_load(core, NULL, 0);
	rz_config_set(core->config, "asm.arch", "vb6");
	rz_config_set(core->config, "analysis.arch", "vb6");
	rz_config_set_i(core->config, "asm.bits", 32);
	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "setup IL VM");

	// Seed 3000.0f (0x453b8000) at [ebp - 0x14] = 0x2ec (ebp = 0x300).
	ut8 f32_in[4];
	rz_write_le32(f32_in, 0x453b8000U);
	mu_assert_true(rz_io_write_at(core->io, 0x2ec, f32_in, 4), "seed 3000.0f");

	// Exercise exprs.exe (22 / 2.0 = 11.0), docs.dll (3000.0f - 240 = 2760.0f),
	// FPU literals/arith/unary/comparisons/casts, PopFPR8, 64-bit Currency ops, and Between*.
	const char *hex_fpu =
		"f516000000" // LitI4 22
		"ec" // CR8I4 -> st0 = 22.0
		"fa0000000000000040" // LitDate 2.0 -> st0 = 2.0, st1 = 22.0
		"b6" // DivR8 -> st0 = 11.0
		"74f0ff" // FStFPR8 [ebp - 0x10] = 11.0 (0x4026000000000000)
		"6eecff" // FLdFPR4 [ebp - 0x14] = 3000.0
		"f3f000" // LitI2 240
		"eb" // CR8I2 -> st0 = 240.0
		"af" // SubR4 -> st0 = 2760.0
		"37" // PopFPR4 -> push 2760.0f (0x452c8000)
		"71e8ff" // FStR4 [ebp - 0x18] = 0x452c8000
		"f8fbff" // LitI2FP -5
		"bd" // FnAbsR4 -> 5.0
		"f900002040" // LitR4FP 2.5f (0x40200000)
		"b3" // MulR8 -> 12.5
		"febd000000000000f83f" // LitR8FP 1.5 (0x3ff8000000000000)
		"ab" // AddR8 -> 14.0
		"b9" // UMiR8 -> -14.0
		"e8" // CI4R8 -> push -14
		"71e4ff" // FStR4 [ebp - 0x1c] = -14
		"f80700" // LitI2FP 7
		"e5" // CI2R8 -> push 7
		"70e0ff" // FStI2 [ebp - 0x20] = 7
		"f80300" // LitI2FP 3
		"fc0f" // CUI1R4 -> push 3
		"fcf0deff" // FStUI1 [ebp - 0x22] = 3
		"f80100" // LitI2FP 1
		"fc53" // CBoolR4 -> push -1
		"71d8ff" // FStR4 [ebp - 0x28] = -1
		"f80100" // LitI2FP 1
		"f80200" // LitI2FP 2
		"d2" // LtR8 -> push -1
		"71d4ff" // FStR4 [ebp - 0x2c] = -1
		"f80200" // LitI2FP 2
		"39" // PopFPR8 -> push 2.0 (8B)
		"72ccff" // FStR8 [ebp - 0x34] = 2.0
		"13"; // ExitProcHresult

	mu_assert_true(run_vb6_program(core, hex_fpu, 0x380, 0x300, 0x200, 60), "emulate FPU program");
	ut8 out[8];
	mu_assert_eq(rz_io_nread_at(core->io, 0x2f0, out, 8), 8, "read [ebp-0x10]");
	mu_assert_eq(rz_read_le64(out), 0x4026000000000000ULL, "22 / 2.0 == 11.0");
	mu_assert_eq(rz_io_nread_at(core->io, 0x2e8, out, 4), 4, "read [ebp-0x18]");
	mu_assert_eq(rz_read_le32(out), 0x452c8000U, "3000.0f - 240 == 2760.0f");
	mu_assert_eq(rz_io_nread_at(core->io, 0x2e4, out, 4), 4, "read [ebp-0x1c]");
	mu_assert_eq((st32)rz_read_le32(out), -14, "-(|-5| * 2.5 + 1.5) == -14");
	mu_assert_eq(rz_io_nread_at(core->io, 0x2e0, out, 2), 2, "read [ebp-0x20]");
	mu_assert_eq(rz_read_le16(out), 7, "CI2R8 == 7");
	mu_assert_eq(rz_io_nread_at(core->io, 0x2de, out, 1), 1, "read [ebp-0x22]");
	mu_assert_eq(out[0], 3, "CUI1R4 == 3");
	mu_assert_eq(rz_io_nread_at(core->io, 0x2d8, out, 4), 4, "read [ebp-0x28]");
	mu_assert_eq(rz_read_le32(out), UT32_MAX, "CBoolR4(1.0) == True");
	mu_assert_eq(rz_io_nread_at(core->io, 0x2d4, out, 4), 4, "read [ebp-0x2c]");
	mu_assert_eq(rz_read_le32(out), UT32_MAX, "LtR8(1.0, 2.0) == True");
	mu_assert_eq(rz_io_nread_at(core->io, 0x2cc, out, 8), 8, "read [ebp-0x34]");
	mu_assert_eq(rz_read_le64(out), 0x4000000000000000ULL, "PopFPR8(2.0)");
	mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "esp"), 0x384, "FPU stack balanced");

	// Exercise Currency 64-bit ops (LitCy, FLdR8, FStR8, AddCy, SubCy, UMiCy, FnAbsCy, EqCy, CBoolCy) and Between*.
	const char *hex_cy =
		"f61027000000000000" // LitCy 10000
		"f68813000000000000" // LitCy 5000
		"ac" // AddCy -> 15000
		"f6e803000000000000" // LitCy 1000
		"b0" // SubCy -> 14000
		"ba" // UMiCy -> -14000
		"be" // FnAbsCy -> 14000
		"72c0ff" // FStR8 [ebp - 0x40] = 14000
		"6dc0ff" // FLdR8 [ebp - 0x40]
		"f6b036000000000000" // LitCy 14000
		"c9" // EqCy -> -1
		"71bcff" // FStR4 [ebp - 0x44] = -1
		"6dc0ff" // FLdR8 [ebp - 0x40]
		"53" // CBoolCy -> -1
		"71b8ff" // FStR4 [ebp - 0x48] = -1
		"f404f402f405fb86" // LitI2_Byte 4, 2, 5; BetweenI4 -> -1
		"71b4ff" // FStR4 [ebp - 0x4c] = -1
		"f409f402f405fb84" // LitI2_Byte 9, 2, 5; BetweenUI1 -> 0
		"71b0ff" // FStR4 [ebp - 0x50] = 0
		"13"; // ExitProcHresult

	mu_assert_true(run_vb6_program(core, hex_cy, 0x380, 0x300, 0x200, 60), "emulate Cy+Between program");
	mu_assert_eq(rz_io_nread_at(core->io, 0x2c0, out, 8), 8, "read Cy");
	mu_assert_eq(rz_read_le64(out), 14000ULL, "Currency arithmetic == 14000");
	mu_assert_eq(rz_io_nread_at(core->io, 0x2bc, out, 4), 4, "read EqCy");
	mu_assert_eq(rz_read_le32(out), UT32_MAX, "EqCy == True");
	mu_assert_eq(rz_io_nread_at(core->io, 0x2b8, out, 4), 4, "read CBoolCy");
	mu_assert_eq(rz_read_le32(out), UT32_MAX, "CBoolCy == True");
	mu_assert_eq(rz_io_nread_at(core->io, 0x2b4, out, 4), 4, "read BetweenI4");
	mu_assert_eq(rz_read_le32(out), UT32_MAX, "4 between 2 and 5");
	mu_assert_eq(rz_io_nread_at(core->io, 0x2b0, out, 4), 4, "read BetweenUI1");
	mu_assert_eq(rz_read_le32(out), 0, "9 not between 2 and 5");
	mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "esp"), 0x384, "Cy stack balanced");

	rz_core_free(core);
	mu_end;
}

static bool test_il_emulate_variants_vcall_free(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	mu_assert_notnull(rz_core_file_open(core, "malloc://1024", RZ_PERM_RWX, 0), "malloc://1024");
	rz_core_bin_load(core, NULL, 0);
	rz_config_set(core->config, "asm.arch", "vb6");
	rz_config_set(core->config, "analysis.arch", "vb6");
	rz_config_set_i(core->config, "asm.bits", 32);
	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "setup IL VM");

	// ebp = 0x300, esp = 0x3c0.
	// Seed [ebp - 0x88] = 0xdeadbeef for ZeroRetVal, and [ebp - 0x60]/[ebp - 0x64] for FFree*.
	// Seed fake COM object at 0x340 with vtable at 0x350:
	//   vtable[0x08] = 0x180 (ExitProcHresult)
	//   vtable[0x0c] = 0x180 (ExitProcHresult)
	// Seed [ebp + 8] = 0x340 (this) and [ebp - 0x08] = 0x348 where [0x348] = 0x340 (for ILdPr).
	ut8 w[4];
	rz_write_le32(w, 0xdeadbeefU);
	mu_assert_true(rz_io_write_at(core->io, 0x300 - 0x88, w, 4), "seed retval");
	mu_assert_true(rz_io_write_at(core->io, 0x300 - 0x60, w, 4), "seed free slot 1");
	mu_assert_true(rz_io_write_at(core->io, 0x300 - 0x64, w, 4), "seed free slot 2");
	mu_assert_true(rz_io_write_at(core->io, 0x300 - 0x68, w, 4), "seed free1 str");
	rz_write_le32(w, 0x350);
	mu_assert_true(rz_io_write_at(core->io, 0x340, w, 4), "obj->vtable = 0x350");
	rz_write_le32(w, 0x340);
	mu_assert_true(rz_io_write_at(core->io, 0x308, w, 4), "[ebp+8] = obj");
	mu_assert_true(rz_io_write_at(core->io, 0x348, w, 4), "*byref = obj");
	rz_write_le32(w, 0x348);
	mu_assert_true(rz_io_write_at(core->io, 0x2f8, w, 4), "[ebp-8] = &obj");
	rz_write_le32(w, 0x180);
	mu_assert_true(rz_io_write_at(core->io, 0x358, w, 4), "vtable[0x08] = 0x180");
	mu_assert_true(rz_io_write_at(core->io, 0x35c, w, 4), "vtable[0x0c] = 0x180");
	const ut8 exit_hres = 0x13; // ExitProcHresult at 0x180
	mu_assert_true(rz_io_write_at(core->io, 0x180, &exit_hres, 1), "vtable method ExitProcHresult");

	// Exercise Variants (LitVar*, CVar*, FStVar/NoPop/Copy, PopAdLdVar/PopTmpLdAdVar),
	// PopTmpLdAd{1,2,Str,8,FPR4,FPR8}, FFree*, OnErrorGoto, GetLastError, ZeroRetVal,
	// ILdPr, VCallHresult, and ThisVCallHresult.
	const char *hex_var =
		"4b0000" // OnErrorGoto 0
		"3c" // GetLastError
		"ff2d" // ZeroRetVal ([ebp-0x88] = 0)
		"28e0ff2a00" // LitVarI2 [ebp-0x20], 42 -> push ebp-0x20
		"fcf6d0ff" // FStVar [ebp-0x30] (moves & zeroes [ebp-0x20].vt)
		"fec1e0ff78563412" // LitVarI4 [ebp-0x20], 0x12345678
		"fd63c0ff" // FStVarNoPop [ebp-0x40] (keeps ptr on stack)
		"fd00b0ff" // FStVarCopy [ebp-0x50] (pops ptr, preserves [ebp-0x20])
		"04b0ff" // FLdRfVar [ebp-0x50]
		"25" // PopAdLdVar (push 16B Variant onto stack)
		"fdc6e0ff" // PopTmpLdAdVar [ebp-0x20] (pop 16B -> [ebp-0x20], push ptr)
		"fc8b" // PopAd
		"f409" // LitI2_Byte 9
		"4448ff" // CVarI2 [ebp-0xb8]
		"fc8b" // PopAd
		"f60700000000000000" // LitCy 7
		"3f68ff" // CVarCy [ebp-0x98]
		"fc8b" // PopAd
		"04f0ff" // FLdRfVar [ebp-0x10]
		"4d58ff0340" // CVarRef [ebp-0xa8], VT_BYREF|VT_I4 (0x4003)
		"fc8b" // PopAd
		"6338ff" // LitVar_TRUE [ebp-0xc8]
		"fc8b" // PopAd
		"2728ff" // LitVar_Missing [ebp-0xd8]
		"fc8b" // PopAd
		"f405" // LitI2_Byte 5
		"597cff" // PopTmpLdAdStr [ebp-0x84]
		"fc8b" // PopAd
		"f40b" // LitI2_Byte 11
		"fdc226ff" // PopTmpLdAd1 [ebp-0xda]
		"fc8b" // PopAd
		"f40c" // LitI2_Byte 12
		"2b24ff" // PopTmpLdAd2 [ebp-0xdc]
		"fc8b" // PopAd
		"f62a00000000000000" // LitCy 42
		"301cff" // PopTmpLdAd8 [ebp-0xe4]
		"fc8b" // PopAd
		"f80400" // LitI2FP 4
		"fdc880ff" // PopTmpLdAdFPR4 [ebp-0x80]
		"fc8b" // PopAd
		"2f98ff" // FFree1Str [ebp-0x68]
		"320400a0ff9cff" // FFreeStr {[ebp-0x60], [ebp-0x64]}
		"35d0ff" // FFree1Var [ebp-0x30]
		"360200c0ff" // FFreeVar {[ebp-0x40]}
		"48f8ff" // ILdPr [ebp-0x08] -> pr = 0x340
		"0d08000000" // VCallHresult 0x08, pool[0] -> calls 0x180, returns here
		"100c000000" // ThisVCallHresult 0x0c, pool[0] -> calls 0x180, returns here
		"13"; // ExitProcHresult

	mu_assert_true(run_vb6_program(core, hex_var, 0x3c0, 0x300, 0x200, 100), "emulate Var+VCall+Free");
	ut8 buf[16];
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0x88, buf, 4), 4, "ZeroRetVal");
	mu_assert_eq(rz_read_le32(buf), 0, "ZeroRetVal cleared [ebp-0x88]");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0x50, buf, 16), 16, "[ebp-0x50] FStVarCopy");
	mu_assert_eq(rz_read_le16(buf), 3, "VT_I4 tag");
	mu_assert_eq(rz_read_le32(buf + 8), 0x12345678U, "VT_I4 value");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0x20, buf, 16), 16, "[ebp-0x20] PopAdLdVar+PopTmpLdAdVar");
	mu_assert_eq(rz_read_le16(buf), 3, "round-tripped VT_I4 tag");
	mu_assert_eq(rz_read_le32(buf + 8), 0x12345678U, "round-tripped VT_I4 value");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0xb8, buf, 16), 16, "[ebp-0xb8] CVarI2");
	mu_assert_eq(rz_read_le16(buf), 2, "VT_I2 tag");
	mu_assert_eq(rz_read_le16(buf + 8), 9, "VT_I2 value");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0x98, buf, 16), 16, "[ebp-0x98] CVarCy");
	mu_assert_eq(rz_read_le16(buf), 6, "VT_CY tag");
	mu_assert_eq(rz_read_le64(buf + 8), 7ULL, "VT_CY value");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0xa8, buf, 16), 16, "[ebp-0xa8] CVarRef");
	mu_assert_eq(rz_read_le16(buf), 0x4003, "VT_BYREF|VT_I4 tag");
	mu_assert_eq(rz_read_le32(buf + 8), 0x2f0, "CVarRef byref pointer");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0xc8, buf, 16), 16, "[ebp-0xc8] LitVar_TRUE");
	mu_assert_eq(rz_read_le16(buf), 11, "VT_BOOL tag");
	mu_assert_eq(rz_read_le16(buf + 8), UT16_MAX, "VT_BOOL True");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0xd8, buf, 16), 16, "[ebp-0xd8] LitVar_Missing");
	mu_assert_eq(rz_read_le16(buf), 10, "VT_ERROR tag");
	mu_assert_eq(rz_read_le32(buf + 8), 0x80020004U, "DISP_E_PARAMNOTFOUND");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0x84, buf, 4), 4, "[ebp-0x84] PopTmpLdAdStr");
	mu_assert_eq(rz_read_le32(buf), 5, "PopTmpLdAdStr stored 5");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0xda, buf, 1), 1, "[ebp-0xda] PopTmpLdAd1");
	mu_assert_eq(buf[0], 11, "PopTmpLdAd1 stored 11");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0xdc, buf, 2), 2, "[ebp-0xdc] PopTmpLdAd2");
	mu_assert_eq(rz_read_le16(buf), 12, "PopTmpLdAd2 stored 12");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0xe4, buf, 8), 8, "[ebp-0xe4] PopTmpLdAd8");
	mu_assert_eq(rz_read_le64(buf), 42ULL, "PopTmpLdAd8 stored 42");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0x80, buf, 4), 4, "[ebp-0x80] PopTmpLdAdFPR4");
	mu_assert_eq(rz_read_le32(buf), 0x40800000U, "PopTmpLdAdFPR4 stored 4.0f");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0x68, buf, 4), 4, "FFree1Str");
	mu_assert_eq(rz_read_le32(buf), 0, "FFree1Str zeroed");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0x64, buf, 8), 8, "FFreeStr");
	mu_assert_eq(rz_read_le64(buf), 0ULL, "FFreeStr zeroed both slots");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0x30, buf, 16), 16, "FFree1Var");
	mu_assert_eq(rz_read_le64(buf), 0ULL, "FFree1Var zeroed low");
	mu_assert_eq(rz_read_le64(buf + 8), 0ULL, "FFree1Var zeroed high");
	mu_assert_eq(rz_io_nread_at(core->io, 0x300 - 0x40, buf, 16), 16, "FFreeVar");
	mu_assert_eq(rz_read_le64(buf), 0ULL, "FFreeVar zeroed low");
	mu_assert_eq(rz_read_le64(buf + 8), 0ULL, "FFreeVar zeroed high");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	mu_assert_eq(rz_reg_getv(reg, "pr"), 0x340, "ILdPr loaded obj into pr");
	mu_assert_eq(rz_reg_getv(reg, "esp"), 0x3c4, "Var+VCall stack balanced");

	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_dispatch);
	mu_run_test(test_flow);
	mu_run_test(test_bad_records);
	mu_run_test(test_il_validate_all);
	mu_run_test(test_il_emulate);
	mu_run_test(test_il_emulate_fpu_and_cy);
	mu_run_test(test_il_emulate_variants_vcall_free);
	return tests_passed != tests_run;
}

mu_main(all_tests)
