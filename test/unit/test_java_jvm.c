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
	char *enriched = bf->o->plugin->enrich_asm(bf, 0, "invokedynamic constant_pool.8 0", 31);
	mu_assert_notnull(enriched, "enrich_asm returned NULL");
	mu_assert_streq(enriched, "invokedynamic run()V 0", "invokedynamic resolution preserves trailing operand without bogus CP#2 prefix");
	free(enriched);

	// Verify enrich_asm respects asm_len on a non-NUL-terminated slice ending in digits (no OOB atoi read)
	// and rejects overflowing constant pool indices cleanly.
	const char non_nul_slice[] = { 'l', 'd', 'c', ' ', 'c', 'o', 'n', 's', 't', 'a', 'n', 't', '_', 'p', 'o', 'o', 'l', '.', '8', '9', '9' };
	enriched = bf->o->plugin->enrich_asm(bf, 0, non_nul_slice, 19);
	mu_assert_notnull(enriched, "bounded non-NUL slice resolved CP #8");
	mu_assert_streq(enriched, "ldc run()V", "did not read digits past asm_len");
	free(enriched);

	enriched = bf->o->plugin->enrich_asm(bf, 0, "ldc constant_pool.99999999999999999", 35);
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

/**
 * \brief Verify BootstrapMethods LambdaMetafactory resolution, trycatch table,
 *        source line info, and constant-pool offset resolution (method/lambda/string/field).
 */
static bool test_java_bsm_trycatch_lines_xrefs(void) {
	// Class "L" with:
	// #1 Utf8 "L", #2 Class #1, #3 Utf8 "java/lang/Object", #4 Class #3,
	// #5 Utf8 "main", #6 Utf8 "()V", #7 Utf8 "lambda$0", #8 Utf8 "Code",
	// #9 Utf8 "BootstrapMethods", #10 Utf8 "SourceFile", #11 Utf8 "L.java",
	// #12 Utf8 "LineNumberTable", #13 Utf8 "hello", #14 String #13,
	// #15 NameAndType #7:#6, #16 Methodref #2:#15 (L.lambda$0()V),
	// #17 MethodHandle kind=6(invokeStatic) ref=#16,
	// #18 Utf8 "run", #19 NameAndType #18:#6,
	// #20 InvokeDynamic bsm_idx=0, nat=#19,
	// #21 Utf8 "f", #22 Utf8 "I", #23 NameAndType #21:#22, #24 Fieldref #2:#23
	const ut8 cls[] = {
		0xca,
		0xfe,
		0xba,
		0xbe,
		0x00,
		0x00,
		0x00,
		0x34,
		0x00,
		0x19, // cp_count = 25 (#1..#24)
		// #1 Utf8 "L"
		0x01,
		0x00,
		0x01,
		'L',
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
		// #5 Utf8 "main"
		0x01,
		0x00,
		0x04,
		'm',
		'a',
		'i',
		'n',
		// #6 Utf8 "()V"
		0x01,
		0x00,
		0x03,
		'(',
		')',
		'V',
		// #7 Utf8 "lambda$0"
		0x01,
		0x00,
		0x08,
		'l',
		'a',
		'm',
		'b',
		'd',
		'a',
		'$',
		'0',
		// #8 Utf8 "Code"
		0x01,
		0x00,
		0x04,
		'C',
		'o',
		'd',
		'e',
		// #9 Utf8 "BootstrapMethods"
		0x01,
		0x00,
		0x10,
		'B',
		'o',
		'o',
		't',
		's',
		't',
		'r',
		'a',
		'p',
		'M',
		'e',
		't',
		'h',
		'o',
		'd',
		's',
		// #10 Utf8 "SourceFile"
		0x01,
		0x00,
		0x0a,
		'S',
		'o',
		'u',
		'r',
		'c',
		'e',
		'F',
		'i',
		'l',
		'e',
		// #11 Utf8 "L.java"
		0x01,
		0x00,
		0x06,
		'L',
		'.',
		'j',
		'a',
		'v',
		'a',
		// #12 Utf8 "LineNumberTable"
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
		// #13 Utf8 "hello"
		0x01,
		0x00,
		0x05,
		'h',
		'e',
		'l',
		'l',
		'o',
		// #14 String #13
		0x08,
		0x00,
		0x0d,
		// #15 NameAndType #7:#6
		0x0c,
		0x00,
		0x07,
		0x00,
		0x06,
		// #16 Methodref #2:#15
		0x0a,
		0x00,
		0x02,
		0x00,
		0x0f,
		// #17 MethodHandle kind=6, ref=#16
		0x0f,
		0x06,
		0x00,
		0x10,
		// #18 Utf8 "run"
		0x01,
		0x00,
		0x03,
		'r',
		'u',
		'n',
		// #19 NameAndType #18:#6
		0x0c,
		0x00,
		0x12,
		0x00,
		0x06,
		// #20 InvokeDynamic bsm_idx=0, nat=#19
		0x12,
		0x00,
		0x00,
		0x00,
		0x13,
		// #21 Utf8 "f"
		0x01,
		0x00,
		0x01,
		'f',
		// #22 Utf8 "I"
		0x01,
		0x00,
		0x01,
		'I',
		// #23 NameAndType #21:#22
		0x0c,
		0x00,
		0x15,
		0x00,
		0x16,
		// #24 Fieldref #2:#23
		0x09,
		0x00,
		0x02,
		0x00,
		0x17,
		// access_flags, this=#2, super=#4, interfaces=0
		0x00,
		0x21,
		0x00,
		0x02,
		0x00,
		0x04,
		0x00,
		0x00,
		// fields_count = 1: private static int f
		0x00,
		0x01,
		0x00,
		0x0a,
		0x00,
		0x15,
		0x00,
		0x16,
		0x00,
		0x00,
		// methods_count = 2
		0x00,
		0x02,
		// method 0: public static main()V
		0x00,
		0x09,
		0x00,
		0x05,
		0x00,
		0x06,
		0x00,
		0x01,
		// Code attr: name=#8, len = 8 + 7 + 2 + 16 (2 exceptions: 1 valid + 1 OOB) + 2 + 12 (LNT) = 47 (0x2f)
		0x00,
		0x08,
		0x00,
		0x00,
		0x00,
		0x2f,
		0x00,
		0x02,
		0x00,
		0x02,
		0x00,
		0x00,
		0x00,
		0x07, // code_length = 7
		0xba,
		0x00,
		0x14,
		0x00,
		0x00, // 0: invokedynamic #20
		0xb1, // 5: return
		0xb1, // 6: catch handler -> return
		0x00,
		0x02, // exceptions_count = 2
		0x00,
		0x00,
		0x00,
		0x06,
		0x00,
		0x06,
		0x00,
		0x00, // valid: [0, 6) -> handler 6
		0x00,
		0x00,
		0x00,
		0x99,
		0x00,
		0x06,
		0x00,
		0x00, // invalid OOB end_pc=0x99 (filtered)
		0x00,
		0x01, // sub-attrs = 1
		0x00,
		0x0c,
		0x00,
		0x00,
		0x00,
		0x06,
		0x00,
		0x01,
		0x00,
		0x00,
		0x00,
		0x0a, // LNT: pc=0 -> line 10
		// method 1: private static lambda$0()V
		0x00,
		0x0a,
		0x00,
		0x07,
		0x00,
		0x06,
		0x00,
		0x01,
		// Code attr: name=#8, len = 8 + 1 + 2 + 2 = 13 (0x0d)
		0x00,
		0x08,
		0x00,
		0x00,
		0x00,
		0x0d,
		0x00,
		0x01,
		0x00,
		0x01,
		0x00,
		0x00,
		0x00,
		0x01,
		0xb1, // return
		0x00,
		0x00,
		0x00,
		0x00,
		// class attributes_count = 2: SourceFile + BootstrapMethods
		0x00,
		0x02,
		// SourceFile (#10, len=2, idx=#11)
		0x00,
		0x0a,
		0x00,
		0x00,
		0x00,
		0x02,
		0x00,
		0x0b,
		// BootstrapMethods (#9, len=8: count=1, method_ref=#17, args_count=1, arg0=#17)
		0x00,
		0x09,
		0x00,
		0x00,
		0x00,
		0x08,
		0x00,
		0x01,
		0x00,
		0x11,
		0x00,
		0x01,
		0x00,
		0x11,
	};

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new failed");
	RzBuffer *buf = rz_buf_new_with_bytes(cls, sizeof(cls));
	mu_assert_notnull(buf, "rz_buf_new_with_bytes failed");

	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "L.class";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "rz_bin_open_buf failed");

	// 1. Enrich invokedynamic #20 resolves BootstrapMethods lambda target
	char *enriched = bf->o->plugin->enrich_asm(bf, 0, "invokedynamic constant_pool.20 0", 32);
	mu_assert_notnull(enriched, "enrich_asm failed");
	mu_assert_streq(enriched, "invokedynamic run()V -> LL;.lambda$0()V 0", "invokedynamic resolves lambda target");
	free(enriched);

	// 2. trycatch exposes valid handler and filters OOB entry
	RzPVector *tcs = rz_bin_file_get_trycatch(bf);
	mu_assert_notnull(tcs, "trycatch vector missing");
	mu_assert_eq(rz_pvector_len(tcs), 1, "exactly 1 valid trycatch entry");
	RzBinTrycatch *tc = rz_pvector_at(tcs, 0);
	mu_assert_eq(tc->handler - tc->source, 6, "handler_pc == 6");

	// 3. Source lines populated from SourceFile + LineNumberTable
	mu_assert_notnull(bf->o->lines, "source line info missing");
	const RzBinSourceLineSample *sample = rz_bin_source_line_info_get_first_at(bf->o->lines, tc->source);
	mu_assert_notnull(sample, "line sample missing at main");
	mu_assert_eq(sample->line, 10, "line number == 10");
	mu_assert_streq(sample->file, "L.java", "source file == L.java");

	// 4. get_offset resolves lambda target ('m'), string UTF-8 ('s'), and local field ('f')
	ut64 lambda_off = bf->o->plugin->get_offset(bf, 'm', 20);
	ut64 direct_off = bf->o->plugin->get_offset(bf, 'm', 16);
	mu_assert_neq(lambda_off, UT64_MAX, "invokedynamic lambda offset resolved");
	mu_assert_eq(lambda_off, direct_off, "invokedynamic lambda matches direct Methodref offset");

	ut64 str_off = bf->o->plugin->get_offset(bf, 's', 14);
	mu_assert_neq(str_off, UT64_MAX, "string offset resolved");
	ut64 fld_off = bf->o->plugin->get_offset(bf, 'f', 24);
	mu_assert_neq(fld_off, UT64_MAX, "field offset resolved");

	// 5. Tag mismatch rejected: 'f' on Methodref/InvokeDynamic and 'm' on Fieldref must return UT64_MAX
	mu_assert_eq(bf->o->plugin->get_offset(bf, 'f', 16), UT64_MAX, "'f' rejects Methodref");
	mu_assert_eq(bf->o->plugin->get_offset(bf, 'f', 20), UT64_MAX, "'f' rejects InvokeDynamic");
	mu_assert_eq(bf->o->plugin->get_offset(bf, 'm', 24), UT64_MAX, "'m' rejects Fieldref");

	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_end;
}

/**
 * \brief Verify StringConcatFactory BSM does not mistake a MethodHandle arg for a lambda target
 *        and empty try ranges (start_pc == end_pc) are filtered out per JVMS 4.7.3.
 */
static bool test_java_bsm_string_concat_and_empty_try(void) {
	// Class "S" with:
	// #1 Utf8 "S", #2 Class #1, #3 Utf8 "java/lang/Object", #4 Class #3,
	// #5 Utf8 "f", #6 Utf8 "()V", #7 Utf8 "Code", #8 Utf8 "BootstrapMethods",
	// #9 Utf8 "java/lang/invoke/StringConcatFactory", #10 Class #9,
	// #11 Utf8 "makeConcatWithConstants", #12 NameAndType #11:#6,
	// #13 Methodref #10:#12 (StringConcatFactory.makeConcatWithConstants),
	// #14 MethodHandle kind=6 ref=#13 (BSM handle),
	// #15 Utf8 "p:\x01", #16 String #15 (recipe),
	// #17 Methodref #2:#18 (S.f()V), #18 NameAndType #5:#6,
	// #19 MethodHandle kind=6 ref=#17 (decoy MethodHandle static arg),
	// #20 InvokeDynamic bsm_idx=0, nat=#12
	const ut8 cls[] = {
		0xca,
		0xfe,
		0xba,
		0xbe,
		0x00,
		0x00,
		0x00,
		0x37,
		0x00,
		0x15, // cp_count = 21 (#1..#20)
		0x01,
		0x00,
		0x01,
		'S', // #1
		0x07,
		0x00,
		0x01, // #2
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
		0x03, // #4
		0x01,
		0x00,
		0x01,
		'f', // #5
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
		0x01,
		0x00,
		0x10,
		'B',
		'o',
		'o',
		't',
		's',
		't',
		'r',
		'a',
		'p',
		'M',
		'e',
		't',
		'h',
		'o',
		'd',
		's', // #8
		0x01,
		0x00,
		0x24,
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
		'i',
		'n',
		'v',
		'o',
		'k',
		'e',
		'/',
		'S',
		't',
		'r',
		'i',
		'n',
		'g',
		'C',
		'o',
		'n',
		'c',
		'a',
		't',
		'F',
		'a',
		'c',
		't',
		'o',
		'r',
		'y', // #9
		0x07,
		0x00,
		0x09, // #10
		0x01,
		0x00,
		0x17,
		'm',
		'a',
		'k',
		'e',
		'C',
		'o',
		'n',
		'c',
		'a',
		't',
		'W',
		'i',
		't',
		'h',
		'C',
		'o',
		'n',
		's',
		't',
		'a',
		'n',
		't',
		's', // #11
		0x0c,
		0x00,
		0x0b,
		0x00,
		0x06, // #12
		0x0a,
		0x00,
		0x0a,
		0x00,
		0x0c, // #13
		0x0f,
		0x06,
		0x00,
		0x0d, // #14
		0x01,
		0x00,
		0x03,
		'p',
		':',
		0x01, // #15
		0x08,
		0x00,
		0x0f, // #16
		0x0a,
		0x00,
		0x02,
		0x00,
		0x12, // #17
		0x0c,
		0x00,
		0x05,
		0x00,
		0x06, // #18
		0x0f,
		0x06,
		0x00,
		0x11, // #19
		0x12,
		0x00,
		0x00,
		0x00,
		0x0c, // #20
		// access_flags, this=#2, super=#4, interfaces=0, fields=0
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
		// methods_count = 1: public static f()V
		0x00,
		0x01,
		0x00,
		0x09,
		0x00,
		0x05,
		0x00,
		0x06,
		0x00,
		0x01,
		// Code attr: len = 8 + 1 + 2 + 8 (1 empty exception [0,0)->0) + 2 = 21 (0x15)
		0x00,
		0x07,
		0x00,
		0x00,
		0x00,
		0x15,
		0x00,
		0x01,
		0x00,
		0x01,
		0x00,
		0x00,
		0x00,
		0x01,
		0xb1, // return
		0x00,
		0x01, // exceptions_count = 1
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00, // empty range start_pc == end_pc (must be filtered)
		0x00,
		0x00, // sub-attrs = 0
		// class attributes_count = 1: BootstrapMethods
		0x00,
		0x01,
		// BSM #0: method_ref=#14 (StringConcatFactory), args_count=2, arg0=#16 (recipe), arg1=#19 (decoy MethodHandle)
		0x00,
		0x08,
		0x00,
		0x00,
		0x00,
		0x0a,
		0x00,
		0x01,
		0x00,
		0x0e,
		0x00,
		0x02,
		0x00,
		0x10,
		0x00,
		0x13,
	};

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new failed");
	RzBuffer *buf = rz_buf_new_with_bytes(cls, sizeof(cls));
	mu_assert_notnull(buf, "rz_buf_new_with_bytes failed");

	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "S.class";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "rz_bin_open_buf failed");

	// Empty try range [0, 0) must be filtered out
	RzPVector *tcs = rz_bin_file_get_trycatch(bf);
	mu_assert_notnull(tcs, "trycatch vector present");
	mu_assert_eq(rz_pvector_len(tcs), 0, "empty try range start_pc == end_pc filtered");

	// StringConcatFactory resolves recipe and must NOT resolve decoy MethodHandle as a lambda call target
	char *enriched = bf->o->plugin->enrich_asm(bf, 0, "invokedynamic constant_pool.20 0", 32);
	mu_assert_notnull(enriched, "enrich_asm succeeded");
	mu_assert_streq(enriched, "invokedynamic makeConcatWithConstants()V [\"p:\\u0001\"] 0", "StringConcatFactory recipe resolved over decoy MethodHandle");
	free(enriched);
	mu_assert_eq(bf->o->plugin->get_offset(bf, 'm', 20), UT64_MAX, "StringConcatFactory does not emit bogus lambda CALL offset");

	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_java_lookupswitch_alignment_and_bounds);
	mu_run_test(test_java_switch_invalid_bounds);
	mu_run_test(test_java_class_code_size_and_indy);
	mu_run_test(test_java_switch_negative_default_and_code_bounds);
	mu_run_test(test_java_bsm_trycatch_lines_xrefs);
	mu_run_test(test_java_bsm_string_concat_and_empty_try);
	return tests_passed != tests_run;
}

mu_main(all_tests)
