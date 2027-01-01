// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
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

int all_tests(void) {
	mu_run_test(test_dispatch);
	mu_run_test(test_flow);
	mu_run_test(test_bad_records);
	return tests_passed != tests_run;
}

mu_main(all_tests)
