// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_io.h>
#include "minunit.h"

/**
 * The skip instructions (sbrc, sbrs, sbic, sbis, cpse) end their basic block: a caller which
 * reads only the bytes of the block passes a buffer which ends with them. The size of the
 * skipped instruction is then read through io, so the IL is still built.
 */
static bool test_avr_skip_at_buffer_end(void) {
	static const struct {
		const char *name;
		const char *hex;
		ut64 jump;
	} cases[] = {
		{ "sbrc r18, 2; rjmp", "22fd0cc0", 0x4 },
		{ "sbrs r24, 3; rjmp", "83ff0cc0", 0x4 },
		{ "sbrc r0, 0; jmp", "00fc0c940500", 0x6 },
		{ "sbrs r0, 0; jmp", "00fe0c940500", 0x6 },
		{ "sbic 0x00, 0; nop", "00990000", 0x4 },
		{ "cpse r0, r0; jmp", "00100c940500", 0x6 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysis *analysis = rz_analysis_new(NULL);
		RzIO *io = rz_io_new();
		mu_assert_notnull(analysis, "analysis");
		mu_assert_notnull(io, "io");
		mu_assert_true(rz_analysis_use(analysis, "avr"), "avr plugin");
		mu_assert_notnull(rz_io_open(io, "malloc://16", RZ_PERM_RW, 0644), "malloc io");
		rz_io_bind(io, rz_analysis_get_io_bind(analysis));
		ut8 bytes[16];
		int size = rz_hex_str2bin(cases[i].hex, bytes);
		mu_assert_true(size > 0 && rz_io_write_at(io, 0, bytes, size), cases[i].name);

		// only the 2 bytes of the skip instruction
		RzAnalysisOp op = { 0 };
		rz_analysis_op_init(&op);
		mu_assert_eq(rz_analysis_op(analysis, &op, 0, bytes, 2, RZ_ANALYSIS_OP_MASK_IL), 2, cases[i].name);
		// the enum may be signed: normalize it before mu_assert_eq widens both operands
		mu_assert_eq(op.type, (ut32)RZ_ANALYSIS_OP_TYPE_CJMP, cases[i].name);
		mu_assert_eq(op.jump, cases[i].jump, cases[i].name);
		mu_assert_notnull(op.il_op, cases[i].name);
		rz_analysis_op_fini(&op);

		// a caller which asks for the size it needs still gets it
		rz_analysis_op_init(&op);
		mu_assert_eq(rz_analysis_op(analysis, &op, 0, bytes, 2, RZ_ANALYSIS_OP_MASK_IL | RZ_ANALYSIS_OP_MASK_INPUT_SIZE), -4, cases[i].name);
		rz_analysis_op_fini(&op);

		rz_io_free(io);
		rz_analysis_free(analysis);
	}
	mu_end;
}

int all_tests() {
	mu_run_test(test_avr_skip_at_buffer_end);
	return tests_passed != tests_run;
}

mu_main(all_tests)
