// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include <rz_analysis.h>
#include <rz_bin.h>
#include <rz_core.h>
#include "minunit.h"

/**
 * \brief Verify lookupswitch padding alignment, exact npairs boundary, and reset after non-sequential seek.
 */
static bool test_java_lookupswitch_alignment_and_bounds(void) {
	// Method starts at pc=0; lookupswitch (0xab) at pc=1 -> 2 pad bytes (offset 2, 3),
	// default=+0x20 at offset 4, npairs=2 at offset 8, pairs at 12..27, then iconst_0 (0x03) at 28.
	const ut8 code[] = {
		0x00, // 0: nop
		0xab, // 1: lookupswitch
		0x00,
		0x00, // 2..3: padding to 4-byte boundary
		0x00,
		0x00,
		0x00,
		0x20, // 4..7: default = +0x20 -> 0x21
		0x00,
		0x00,
		0x00,
		0x02, // 8..11: npairs = 2
		0x00,
		0x00,
		0x00,
		0x0a, // 12..15: match 10
		0x00,
		0x00,
		0x00,
		0x10, // 16..19: offset +0x10 -> 0x11
		0x00,
		0x00,
		0x00,
		0x14, // 20..23: match 20
		0x00,
		0x00,
		0x00,
		0x18, // 24..27: offset +0x18 -> 0x19
		0x03, // 28: iconst_0 (must NOT be eaten as a 3rd lookupswitch case!)
	};

	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "rz_asm_new failed");
	mu_assert_true(rz_asm_use(a, "java"), "rz_asm_use(java) failed");

	RzAsmOp aop = { 0 };
	rz_asm_set_pc(a, 1);
	int sz = rz_asm_disassemble(a, &aop, code + 1, sizeof(code) - 1);
	mu_assert_eq(sz, 11, "lookupswitch header size (1 op + 2 pad + 8 hdr)");
	mu_assert_streq(rz_asm_op_get_asm(&aop), "lookupswitch default: 0x21", "lookupswitch default target");
	rz_asm_op_fini(&aop);

	rz_asm_set_pc(a, 12);
	sz = rz_asm_disassemble(a, &aop, code + 12, sizeof(code) - 12);
	mu_assert_eq(sz, 8, "case 0 size");
	mu_assert_streq(rz_asm_op_get_asm(&aop), "case 10: goto 0x11", "case 0 text");
	rz_asm_op_fini(&aop);

	rz_asm_set_pc(a, 20);
	sz = rz_asm_disassemble(a, &aop, code + 20, sizeof(code) - 20);
	mu_assert_eq(sz, 8, "case 1 size");
	mu_assert_streq(rz_asm_op_get_asm(&aop), "case 20: goto 0x19", "case 1 text");
	rz_asm_op_fini(&aop);

	// Next instruction at pc=28 must be iconst_0 (not a spurious 3rd pair)
	rz_asm_set_pc(a, 28);
	sz = rz_asm_disassemble(a, &aop, code + 28, sizeof(code) - 28);
	mu_assert_eq(sz, 1, "post-lookupswitch instruction size");
	mu_assert_streq(rz_asm_op_get_asm(&aop), "iconst_0", "post-lookupswitch opcode");
	rz_asm_op_fini(&aop);

	// Non-sequential jump out of an active switch must reset asm switch state
	rz_asm_set_pc(a, 1);
	sz = rz_asm_disassemble(a, &aop, code + 1, sizeof(code) - 1);
	mu_assert_eq(sz, 11, "re-enter lookupswitch");
	rz_asm_op_fini(&aop);

	rz_asm_set_pc(a, 28);
	sz = rz_asm_disassemble(a, &aop, code + 28, sizeof(code) - 28);
	mu_assert_eq(sz, 1, "non-sequential jump resets asm switch state");
	mu_assert_streq(rz_asm_op_get_asm(&aop), "iconst_0", "non-sequential jump opcode");
	rz_asm_op_fini(&aop);
	rz_asm_free(a);

	// Same checks in RzAnalysis
	RzAnalysis *an = rz_analysis_new(NULL);
	mu_assert_notnull(an, "rz_analysis_new failed");
	mu_assert_true(rz_analysis_use(an, "java"), "rz_analysis_use(java) failed");

	RzAnalysisOp op = { 0 };
	rz_analysis_op_init(&op);
	sz = rz_analysis_op(an, &op, 1, code + 1, sizeof(code) - 1, RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_eq(sz, 11, "analysis lookupswitch hdr size");
	mu_assert_eq(op.jump, 0x21, "analysis lookupswitch default jump");
	rz_analysis_op_fini(&op);

	rz_analysis_op_init(&op);
	sz = rz_analysis_op(an, &op, 12, code + 12, sizeof(code) - 12, RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_eq(sz, 8, "analysis case 0 size");
	mu_assert_eq(op.jump, 0x11, "analysis case 0 jump");
	rz_analysis_op_fini(&op);

	rz_analysis_op_init(&op);
	sz = rz_analysis_op(an, &op, 20, code + 20, sizeof(code) - 20, RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_eq(sz, 8, "analysis case 1 size");
	mu_assert_eq(op.jump, 0x19, "analysis case 1 jump");
	rz_analysis_op_fini(&op);

	rz_analysis_op_init(&op);
	sz = rz_analysis_op(an, &op, 28, code + 28, sizeof(code) - 28, RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_eq(sz, 1, "analysis post-switch op size");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_PUSH, "analysis post-switch op type");
	rz_analysis_op_fini(&op);

	// Enter lookupswitch, then seek forward non-contiguously: switch state must reset
	rz_analysis_op_init(&op);
	sz = rz_analysis_op(an, &op, 1, code + 1, sizeof(code) - 1, RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_eq(sz, 11, "re-enter analysis lookupswitch");
	rz_analysis_op_fini(&op);

	rz_analysis_op_init(&op);
	sz = rz_analysis_op(an, &op, 28, code + 28, sizeof(code) - 28, RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_eq(sz, 1, "non-contiguous forward seek resets analysis switch state");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_PUSH, "reset op is iconst_0");
	rz_analysis_op_fini(&op);

	rz_analysis_free(an);
	mu_end;
}

/**
 * \brief Reject malformed tableswitch (high < low) and lookupswitch (negative/huge npairs) and handle npairs == 0.
 */
static bool test_java_switch_invalid_bounds(void) {
	RzAnalysis *an = rz_analysis_new(NULL);
	mu_assert_notnull(an, "rz_analysis_new failed");
	mu_assert_true(rz_analysis_use(an, "java"), "rz_analysis_use(java) failed");

	// tableswitch at pc=0 (3 pad bytes): default=0x10, low=10, high=2 (high < low -> invalid)
	const ut8 bad_ts[] = {
		0xaa,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x10,
		0x00,
		0x00,
		0x00,
		0x0a,
		0x00,
		0x00,
		0x00,
		0x02,
	};
	RzAnalysisOp op = { 0 };
	rz_analysis_op_init(&op);
	int sz = rz_analysis_op(an, &op, 0, bad_ts, sizeof(bad_ts), RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_true(sz <= 0, "tableswitch with high < low must fail");
	rz_analysis_op_fini(&op);

	// lookupswitch at pc=0: default=0x10, npairs=-1 (0xffffffff -> invalid)
	const ut8 bad_ls[] = {
		0xab,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x10,
		0xff,
		0xff,
		0xff,
		0xff,
	};
	rz_analysis_op_init(&op);
	sz = rz_analysis_op(an, &op, 0, bad_ls, sizeof(bad_ls), RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_true(sz <= 0, "lookupswitch with negative npairs must fail");
	rz_analysis_op_fini(&op);

	// lookupswitch with npairs == 0 followed immediately by return (0xb1)
	const ut8 empty_ls[] = {
		0xab,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x0c,
		0x00,
		0x00,
		0x00,
		0x00,
		0xb1, // return
	};
	rz_analysis_op_init(&op);
	sz = rz_analysis_op(an, &op, 0, empty_ls, sizeof(empty_ls), RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_eq(sz, 12, "lookupswitch npairs=0 hdr size");
	rz_analysis_op_fini(&op);

	rz_analysis_op_init(&op);
	sz = rz_analysis_op(an, &op, 12, empty_ls + 12, 1, RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_eq(sz, 1, "op after npairs=0 lookupswitch is decoded normally");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_RET, "return after npairs=0 lookupswitch");
	rz_analysis_op_fini(&op);

	rz_analysis_free(an);
	mu_end;
}

/**
 * \brief Verify .code section size == code_length, enrich_asm preserves trailing operands,
 *        and CONSTANT_InvokeDynamic with bsm_idx > 0 does not resolve CP #bsm_idx.
 */
static bool test_java_class_code_size_and_indy(void) {
	// Minimal Java 8 class with:
	// #1: Utf8 "T", #2: Class #1, #3: Utf8 "java/lang/Object", #4: Class #3,
	// #5: Utf8 "run", #6: Utf8 "()V", #7: NameAndType #5:#6,
	// #8: InvokeDynamic bsm_idx=2, nat=#7 (bsm_idx=2 points to Class #1 if mistakenly treated as CP!),
	// #9: Utf8 "Code", #10: Utf8 "LineNumberTable",
	// Method run()V with code_length=1 (0xb1 return) + LineNumberTable sub-attribute (makes attr_len > code_len).
	const ut8 cls[] = {
		0xca,
		0xfe,
		0xba,
		0xbe, // magic
		0x00,
		0x00,
		0x00,
		0x34, // minor 0, major 52 (Java 8)
		0x00,
		0x0b, // constant_pool_count = 11 (#1..#10)
		// #1 Utf8 "T"
		0x01,
		0x00,
		0x01,
		'T',
		// #2 Class #1
		0x07,
		0x00,
		0x01,
		// #3 Utf8 "java/lang/Object"
		0x01,
		0x00,
		0x10,
		'j',
		'a',
		'v',
		'a',
		'/',
		'l',
		'a',
		'n',
		'g',
		'/',
		'O',
		'b',
		'j',
		'e',
		'c',
		't',
		// #4 Class #3
		0x07,
		0x00,
		0x03,
		// #5 Utf8 "run"
		0x01,
		0x00,
		0x03,
		'r',
		'u',
		'n',
		// #6 Utf8 "()V"
		0x01,
		0x00,
		0x03,
		'(',
		')',
		'V',
		// #7 NameAndType #5:#6
		0x0c,
		0x00,
		0x05,
		0x00,
		0x06,
		// #8 InvokeDynamic bsm_idx=2, nat=#7
		0x12,
		0x00,
		0x02,
		0x00,
		0x07,
		// #9 Utf8 "Code"
		0x01,
		0x00,
		0x04,
		'C',
		'o',
		'd',
		'e',
		// #10 Utf8 "LineNumberTable"
		0x01,
		0x00,
		0x0f,
		'L',
		'i',
		'n',
		'e',
		'N',
		'u',
		'm',
		'b',
		'e',
		'r',
		'T',
		'a',
		'b',
		'l',
		'e',
		// access_flags, this_class=#2, super_class=#4, interfaces=0, fields=0
		0x00,
		0x21,
		0x00,
		0x02,
		0x00,
		0x04,
		0x00,
		0x00,
		0x00,
		0x00,
		// methods_count = 1
		0x00,
		0x01,
		// public static run()V, attributes_count=1
		0x00,
		0x09,
		0x00,
		0x05,
		0x00,
		0x06,
		0x00,
		0x01,
		// Code attribute: name=#9, attr_len=25 (8 hdr + 1 code + 2 exc + 2 attrs_cnt + 12 LNT)
		0x00,
		0x09,
		0x00,
		0x00,
		0x00,
		0x19,
		0x00,
		0x01,
		0x00,
		0x01, // max_stack=1, max_locals=1
		0x00,
		0x00,
		0x00,
		0x01, // code_length=1
		0xb1, // return
		0x00,
		0x00, // exceptions=0
		0x00,
		0x01, // sub-attributes=1
		// LineNumberTable: name=#10, len=6, entries=1 (start_pc=0, line=42)
		0x00,
		0x0a,
		0x00,
		0x00,
		0x00,
		0x06,
		0x00,
		0x01,
		0x00,
		0x00,
		0x00,
		0x2a,
		// class attributes_count = 0
		0x00,
		0x00,
	};

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new failed");
	RzBuffer *buf = rz_buf_new_with_bytes(cls, sizeof(cls));
	mu_assert_notnull(buf, "rz_buf_new_with_bytes failed");

	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "T.class";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "rz_bin_open_buf failed");
	mu_assert_notnull(bf->o, "bin object missing");
	mu_assert_notnull(bf->o->plugin, "plugin missing");
	mu_assert_streq(bf->o->plugin->name, "java", "loaded with java plugin");

	// Verify .code section size equals code_length (1), not attr_len (25)
	bool found_code_sec = false;
	void **it;
	rz_pvector_foreach (bf->o->sections, it) {
		RzBinSection *sec = *it;
		if (rz_str_endswith(sec->name, ".code")) {
			found_code_sec = true;
			mu_assert_eq(sec->size, 1, ".code section size must equal code_length");
			mu_assert_eq(sec->vsize, 1, ".code section vsize must equal code_length");
		}
	}
	mu_assert_true(found_code_sec, "found .code section");

	// Verify method symbol size equals code_length (1)
	bool found_method_sym = false;
	rz_pvector_foreach (bf->o->symbols, it) {
		RzBinSymbol *sym = *it;
		if (!sym->is_imported && RZ_STR_EQ(sym->type, RZ_BIN_TYPE_FUNC_STR)) {
			found_method_sym = true;
			mu_assert_eq(sym->size, 1, "method symbol size must equal code_length");
		}
	}
	mu_assert_true(found_method_sym, "found method symbol");

	// Verify enrich_asm resolves InvokeDynamic #8 cleanly (no bogus LT;. prefix from CP #2)
	// AND preserves trailing operand (" 0")
	char *enriched = bf->o->plugin->enrich_asm(bf, "invokedynamic constant_pool.8 0", 31);
	mu_assert_notnull(enriched, "enrich_asm returned NULL");
	mu_assert_streq(enriched, "invokedynamic run()V 0", "invokedynamic resolution preserves trailing operand without bogus CP#2 prefix");
	free(enriched);

	// Verify enrich_asm respects asm_len on a non-NUL-terminated slice ending in digits (no OOB atoi read)
	// and rejects overflowing constant pool indices cleanly.
	const char non_nul_slice[] = { 'l', 'd', 'c', ' ', 'c', 'o', 'n', 's', 't', 'a', 'n', 't', '_', 'p', 'o', 'o', 'l', '.', '8', '9', '9' };
	enriched = bf->o->plugin->enrich_asm(bf, non_nul_slice, 19);
	mu_assert_notnull(enriched, "bounded non-NUL slice resolved CP #8");
	mu_assert_streq(enriched, "ldc run()V", "did not read digits past asm_len");
	free(enriched);

	enriched = bf->o->plugin->enrich_asm(bf, "ldc constant_pool.99999999999999999", 35);
	mu_assert_null(enriched, "overflowing constant_pool index rejected");

	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_end;
}

/**
 * \brief Verify backward (negative) pc_default offsets in lookupswitch/tableswitch sign-extend
 *        properly in both asm and analysis, and malformed oversized code_length is rejected.
 */
static bool test_java_switch_negative_default_and_code_bounds(void) {
	// lookupswitch at pc=0x20 (3 pad bytes): default = -16 (0xfffffff0 -> 0x10), npairs = 0
	const ut8 neg_ls[] = {
		0xab,
		0x00,
		0x00,
		0x00,
		0xff,
		0xff,
		0xff,
		0xf0,
		0x00,
		0x00,
		0x00,
		0x00,
	};
	// tableswitch at pc=0x20 (3 pad bytes): default = -8 (0xfffffff8 -> 0x18), low = -1, high = -1
	const ut8 neg_ts[] = {
		0xaa,
		0x00,
		0x00,
		0x00,
		0xff,
		0xff,
		0xff,
		0xf8,
		0xff,
		0xff,
		0xff,
		0xff,
		0xff,
		0xff,
		0xff,
		0xff,
		0xff,
		0xff,
		0xff,
		0xfc, // case -1: offset -4 -> 0x1c
	};

	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "rz_asm_new failed");
	mu_assert_true(rz_asm_use(a, "java"), "rz_asm_use failed");

	RzAsmOp aop = { 0 };
	rz_asm_set_pc(a, 0x20);
	int sz = rz_asm_disassemble(a, &aop, neg_ls, sizeof(neg_ls));
	mu_assert_eq(sz, 12, "neg lookupswitch hdr size");
	mu_assert_streq(rz_asm_op_get_asm(&aop), "lookupswitch default: 0x10", "lookupswitch negative default sign-extended");
	rz_asm_op_fini(&aop);

	rz_asm_set_pc(a, 0x20);
	sz = rz_asm_disassemble(a, &aop, neg_ts, sizeof(neg_ts));
	mu_assert_eq(sz, 16, "neg tableswitch hdr size");
	mu_assert_streq(rz_asm_op_get_asm(&aop), "tableswitch default: 0x18", "tableswitch negative default sign-extended");
	rz_asm_op_fini(&aop);

	rz_asm_set_pc(a, 0x30);
	sz = rz_asm_disassemble(a, &aop, neg_ts + 16, 4);
	mu_assert_eq(sz, 4, "neg tableswitch case size");
	mu_assert_streq(rz_asm_op_get_asm(&aop), "case -1: goto 0x1c", "tableswitch negative case value & offset");
	rz_asm_op_fini(&aop);
	rz_asm_free(a);

	// Minimal class with malicious Code.code_length = 0x7fffffff exceeding attribute_length
	const ut8 bad_code_cls[] = {
		0xca,
		0xfe,
		0xba,
		0xbe,
		0x00,
		0x00,
		0x00,
		0x34,
		0x00,
		0x08, // cp_count = 8 (#1..#7)
		0x01,
		0x00,
		0x01,
		'B', // #1
		0x07,
		0x00,
		0x01, // #2 Class B
		0x01,
		0x00,
		0x10,
		'j',
		'a',
		'v',
		'a',
		'/',
		'l',
		'a',
		'n',
		'g',
		'/',
		'O',
		'b',
		'j',
		'e',
		'c',
		't', // #3
		0x07,
		0x00,
		0x03, // #4 Class Object
		0x01,
		0x00,
		0x01,
		'm', // #5
		0x01,
		0x00,
		0x03,
		'(',
		')',
		'V', // #6
		0x01,
		0x00,
		0x04,
		'C',
		'o',
		'd',
		'e', // #7
		0x00,
		0x21,
		0x00,
		0x02,
		0x00,
		0x04,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x01, // methods_count = 1
		0x00,
		0x09,
		0x00,
		0x05,
		0x00,
		0x06,
		0x00,
		0x01,
		// Code attr: attr_len = 13, but bogus code_length = 0x7fffffff
		0x00,
		0x07,
		0x00,
		0x00,
		0x00,
		0x0d,
		0x00,
		0x01,
		0x00,
		0x01,
		0x7f,
		0xff,
		0xff,
		0xff,
		0xb1,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
	};
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new failed");
	RzBuffer *buf = rz_buf_new_with_bytes(bad_code_cls, sizeof(bad_code_cls));
	mu_assert_notnull(buf, "rz_buf_new_with_bytes failed");
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "BadCode.class";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "class still opens safely");
	void **it;
	rz_pvector_foreach (bf->o->sections, it) {
		RzBinSection *sec = *it;
		mu_assert_false(rz_str_endswith(sec->name, ".code"), "oversized Code attribute must not emit .code section");
	}
	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_java_lookupswitch_alignment_and_bounds);
	mu_run_test(test_java_switch_invalid_bounds);
	mu_run_test(test_java_class_code_size_and_indy);
	mu_run_test(test_java_switch_negative_default_and_code_bounds);
	return tests_passed != tests_run;
}

mu_main(all_tests)
