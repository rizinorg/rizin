// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_asm.h>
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

static bool test_assemble_roundtrip(void) {
	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "rz_asm_new");
	mu_assert_true(rz_asm_setup(a, "vb6", 32, false), "rz_asm_setup vb6");
	unsigned assembled = 0;
	for (unsigned table = 0; table < 6; table++) {
		for (unsigned index = 0; index < (table ? 256 : 251); index++) {
			ut8 bytes[16] = { 0 };
			unsigned pos = table ? 2 : 1;
			if (table) {
				bytes[0] = 0xfa + table;
			}
			bytes[pos - 1] = index;
			bytes[pos] = table == 4 && index >= 0xaa && index <= 0xad && index != 0xab ? 10 : 8;
			// Non-zero operand pattern after the 16-bit count field to verify little-endian encoding.
			for (unsigned k = pos + 2; k < sizeof(bytes); k++) {
				bytes[k] = (ut8)(k & 0x7f);
			}
			RzAsmOp dec1 = { 0 };
			rz_asm_op_init(&dec1);
			int n = rz_asm_disassemble(a, &dec1, bytes, sizeof(bytes));
			if (n <= 0) {
				rz_asm_op_fini(&dec1);
				continue;
			}
			char *text1 = rz_str_dup(rz_asm_op_get_asm(&dec1));
			rz_asm_op_fini(&dec1);
			mu_assert_notnull(text1, "disassembled text");

			RzAsmOp enc = { 0 };
			rz_asm_op_init(&enc);
			char *err = NULL;
			RzAsmAssembleStatus st = rz_asm_assemble_instruction(a, &enc, text1, &err);
			mu_assert_eq(st, RZ_ASM_ASSEMBLE_OK, text1);
			mu_assert_null(err, text1);
			mu_assert_true(enc.size > 0, text1);

			if (table == 0 && rz_asm_op_get_buf(&enc)[0] == index) {
				mu_assert_eq(enc.size, n, text1);
				mu_assert_memeq(rz_asm_op_get_buf(&enc), bytes, n, text1);
			} else {
				mu_assert_true(enc.size <= n, text1);
			}

			RzAsmOp dec2 = { 0 };
			rz_asm_op_init(&dec2);
			int n2 = rz_asm_disassemble(a, &dec2, rz_asm_op_get_buf(&enc), enc.size);
			mu_assert_eq(n2, enc.size, text1);
			mu_assert_streq(rz_asm_op_get_asm(&dec2), text1, "round-trip disasm");

			rz_asm_op_fini(&dec2);
			rz_asm_op_fini(&enc);
			free(text1);
			assembled++;
		}
	}
	mu_assert_eq(assembled, 1158, "round-tripped opcodes");

	// Additional operand forms: case insensitivity, bare frame offsets, empty counted list, negative 64-bit literal.
	static const struct {
		const char *text;
		const char *hex;
	} extra[] = {
		{ "branch 0x1234", "1e3412" },
		{ "FLdI2 [EBP - 0x8000]", "6b0080" },
		{ "FLdI2 [ebp]", "6b0000" },
		{ "FLdI2 -0x10", "6bf0ff" },
		{ "FLdI2 0xfff0", "6bf0ff" },
		{ "LitStr 0x3", "1b0300" },
		{ "LitStr pool[0x3]", "1b0300" },
		{ "OnGoto {}", "fe960000" },
		{ "OnGoto {0x10, 0x30}", "fe96040010003000" },
		{ "LitCy -1", "f6ffffffffffffffff" },
		{ "LitCy 0x0102030405060708", "f60807060504030201" },
		{ "LitI2_Byte -1", "f4ff" },
		{ "LitI2 -1", "f3ffff" },
		{ "LitI4 -1", "f5ffffffff" },
		{ "Resume 0xffff", "fd0cffff" },
		{ "OnErrorGoto 0x0", "4b0000" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(extra); i++) {
		RzAsmOp op = { 0 };
		rz_asm_op_init(&op);
		char *err = NULL;
		RzAsmAssembleStatus st = rz_asm_assemble_instruction(a, &op, extra[i].text, &err);
		mu_assert_eq(st, RZ_ASM_ASSEMBLE_OK, extra[i].text);
		mu_assert_null(err, extra[i].text);
		char *hex = rz_asm_op_get_hex(&op);
		mu_assert_streq(hex, extra[i].hex, extra[i].text);
		free(hex);
		rz_asm_op_fini(&op);
	}
	rz_asm_free(a);
	mu_end;
}

static bool test_assemble_errors(void) {
	static const struct {
		const char *text;
		RzAsmAssembleStatus status;
	} bad[] = {
		{ "", RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION },
		{ "   ", RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION },
		{ "NoSuchOpcode", RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION },
		{ "ExitProc 0x1", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "Branch", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "Branch 0x10000", RZ_ASM_ASSEMBLE_OUT_OF_RANGE },
		{ "ImpAdCallFPR4 pool[0x0] 0x0", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "FLdI2 [eax + 0x4]", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "FLdI2 [ebp + ]", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "FLdI2 [ebp + 0x8000]", RZ_ASM_ASSEMBLE_OUT_OF_RANGE },
		{ "FLdI2 [ebp - 0x8001]", RZ_ASM_ASSEMBLE_OUT_OF_RANGE },
		{ "FLdI2 [ebp + 0x4", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "FLdI2 0x10000", RZ_ASM_ASSEMBLE_OUT_OF_RANGE },
		{ "FLdI2 xyz", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "LitStr pool[xyz]", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "LitStr pool[0x1", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "LitStr pool[0x10000]", RZ_ASM_ASSEMBLE_OUT_OF_RANGE },
		{ "LitStr 0x10000", RZ_ASM_ASSEMBLE_OUT_OF_RANGE },
		{ "LitStr xyz", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "LitI2_Byte 0x100", RZ_ASM_ASSEMBLE_OUT_OF_RANGE },
		{ "LitI2_Byte -0x81", RZ_ASM_ASSEMBLE_OUT_OF_RANGE },
		{ "LitI2_Byte xyz", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "LitI2 0x10000", RZ_ASM_ASSEMBLE_OUT_OF_RANGE },
		{ "LitI2 xyz", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "LitI4 0x100000000", RZ_ASM_ASSEMBLE_OUT_OF_RANGE },
		{ "LitI4 xyz", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "LitCy -xyz", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "LitCy xyz", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "OnGoto 0x10", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "OnGoto {0x10 0x20}", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "OnGoto {0x10, 0x20", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "OnGoto {0x10000}", RZ_ASM_ASSEMBLE_OUT_OF_RANGE },
		{ "LateMemNamedCall pool[0x0] 0x1, {pool[0x2]}", RZ_ASM_ASSEMBLE_INVALID_OPERANDS },
		{ "LateMemNamedCall pool[0x10000], 0x1, {pool[0x2]}", RZ_ASM_ASSEMBLE_OUT_OF_RANGE },
	};
	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "rz_asm_new");
	mu_assert_true(rz_asm_setup(a, "vb6", 32, false), "rz_asm_setup vb6");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad); i++) {
		RzAsmOp op = { 0 };
		rz_asm_op_init(&op);
		char *err = NULL;
		RzAsmAssembleStatus st = rz_asm_assemble_instruction(a, &op, bad[i].text, &err);
		mu_assert_eq(st, bad[i].status, bad[i].text);
		mu_assert_notnull(err, bad[i].text);
		free(err);
		rz_asm_op_fini(&op);
	}
	rz_asm_free(a);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_dispatch);
	mu_run_test(test_flow);
	mu_run_test(test_bad_records);
	mu_run_test(test_assemble_roundtrip);
	mu_run_test(test_assemble_errors);
	return tests_passed != tests_run;
}

mu_main(all_tests)
