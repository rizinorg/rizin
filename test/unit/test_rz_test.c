// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#define main not_main
#include "../../binrz/rz-test/rz-test.c"
#include "../../binrz/rz-test/load.c"
#include "../../binrz/rz-test/run.c"
#undef main

#include "minunit.h"

#define FILENAME "unit/rz_test_cmd_test"

bool test_rz_test_database_load_cmd(void) {
	RzTestDatabase *db = rz_test_test_database_new();
	database_load(db, FILENAME, 1);

	mu_assert_eq(rz_pvector_len(&db->tests), 4, "tests count");

	RzTest *test = rz_pvector_at(&db->tests, 0);
	mu_assert_eq(test->type, RZ_TEST_TYPE_CMD, "test type");
	RzCmdTest *cmd_test = test->cmd_test;
	mu_assert_streq(cmd_test->name.value, "multiline0", "name");
	mu_assert_streq(cmd_test->file.value, "=", "file");
	mu_assert_streq(cmd_test->cmds.value, "rm -rf /\n", "cmds");
	mu_assert_streq(cmd_test->expect.value, "expected\noutput\n", "expect");
	mu_assert_eq(cmd_test->expect.line_begin, 6, "line begin");
	mu_assert_eq(cmd_test->expect.line_end, 10, "line begin");

	test = rz_pvector_at(&db->tests, 1);
	mu_assert_eq(test->type, RZ_TEST_TYPE_CMD, "test type");
	cmd_test = test->cmd_test;
	mu_assert_streq(cmd_test->name.value, "singleline0", "name");
	mu_assert_streq(cmd_test->expect.value, "", "expect");
	mu_assert_eq(cmd_test->expect.line_begin, 17, "line begin");
	mu_assert_eq(cmd_test->expect.line_end, 18, "line begin");

	test = rz_pvector_at(&db->tests, 2);
	mu_assert_eq(test->type, RZ_TEST_TYPE_CMD, "test type");
	cmd_test = test->cmd_test;
	mu_assert_streq(cmd_test->name.value, "multiline1", "name");
	mu_assert_streq(cmd_test->expect.value, "more\nexpected\noutput\n", "expect");
	mu_assert_eq(cmd_test->expect.line_begin, 25, "line begin");
	mu_assert_eq(cmd_test->expect.line_end, 30, "line begin");

	test = rz_pvector_at(&db->tests, 3);
	mu_assert_eq(test->type, RZ_TEST_TYPE_CMD, "test type");
	cmd_test = test->cmd_test;
	mu_assert_streq(cmd_test->name.value, "singleline1", "name");
	mu_assert_streq(cmd_test->expect.value, "", "expect");
	mu_assert_eq(cmd_test->expect.line_begin, 37, "line begin");
	mu_assert_eq(cmd_test->expect.line_end, 38, "line begin");

	rz_test_test_database_free(db);
	mu_end;
}

bool test_rz_test_fix(void) {
	RzTestDatabase *db = rz_test_test_database_new();
	database_load(db, FILENAME, 1);

	RzPVector *results = rz_pvector_new((RzPVectorFree)rz_test_test_result_info_free);

	RzTestResultInfo *result0 = RZ_NEW0(RzTestResultInfo);
	rz_pvector_push(results, result0);
	result0->test = rz_pvector_at(&db->tests, 0);
	result0->result = RZ_TEST_RESULT_FAILED;
	result0->proc_out = RZ_NEW0(RzSubprocessOutput);
	result0->proc_out->out = (ut8 *)strdup("fixed\nresult\nfor\n0\n");
	result0->proc_out->out_len = strlen((char *)result0->proc_out->out);
	result0->proc_out->err = (ut8 *)strdup("");
	result0->proc_out->err_len = strlen((char *)result0->proc_out->err);

	RzTestResultInfo *result1 = RZ_NEW0(RzTestResultInfo);
	rz_pvector_push(results, result1);
	result1->test = rz_pvector_at(&db->tests, 1);
	result1->result = RZ_TEST_RESULT_FAILED;
	result1->proc_out = RZ_NEW0(RzSubprocessOutput);
	result1->proc_out->out = (ut8 *)strdup("fixed\nresult\nfor\n1\n");
	result1->proc_out->out_len = strlen((char *)result1->proc_out->out);
	result1->proc_out->err = (ut8 *)strdup("");
	result1->proc_out->err_len = strlen((char *)result1->proc_out->err);

	RzTestResultInfo *result2 = RZ_NEW0(RzTestResultInfo);
	rz_pvector_push(results, result2);
	result2->test = rz_pvector_at(&db->tests, 2);
	result2->result = RZ_TEST_RESULT_FAILED;
	result2->proc_out = RZ_NEW0(RzSubprocessOutput);
	result2->proc_out->out = (ut8 *)strdup("fixed\nresult\nfor\n2\n");
	result2->proc_out->out_len = strlen((char *)result2->proc_out->out);
	result2->proc_out->err = (ut8 *)strdup("");
	result2->proc_out->err_len = strlen((char *)result2->proc_out->err);

	RzTestResultInfo *result3 = RZ_NEW0(RzTestResultInfo);
	rz_pvector_push(results, result3);
	result3->test = rz_pvector_at(&db->tests, 3);
	result3->result = RZ_TEST_RESULT_FAILED;
	result3->proc_out = RZ_NEW0(RzSubprocessOutput);
	result3->proc_out->out = (ut8 *)strdup("fixed\nresult\nfor\n3\n");
	result3->proc_out->err = (ut8 *)strdup("");

	char *content = rz_file_slurp(FILENAME, NULL);
	mu_assert("test file", content);

	char *newc = replace_cmd_kv(result0->test->path, content, result0->test->cmd_test->expect.line_begin,
		result0->test->cmd_test->expect.line_end, "EXPECT", (char *)result0->proc_out->out, results);
	mu_assert("fixed", newc);
	free(content);
	content = newc;

	newc = replace_cmd_kv(result1->test->path, content, result1->test->cmd_test->expect.line_begin,
		result1->test->cmd_test->expect.line_end, "EXPECT", (char *)result1->proc_out->out, results);
	mu_assert("fixed", newc);
	free(content);
	content = newc;

	newc = replace_cmd_kv(result2->test->path, content, result2->test->cmd_test->expect.line_begin,
		result2->test->cmd_test->expect.line_end, "EXPECT", (char *)result2->proc_out->out, results);
	mu_assert("fixed", newc);
	free(content);
	content = newc;

	newc = replace_cmd_kv(result3->test->path, content, result3->test->cmd_test->expect.line_begin,
		result3->test->cmd_test->expect.line_end, "EXPECT", (char *)result3->proc_out->out, results);
	mu_assert("fixed", newc);
	free(content);
	content = newc;

	rz_pvector_free(results);

	mu_assert_streq(content,
		"NAME=multiline0\n"
		"FILE==\n"
		"CMDS=<<EOF\n"
		"rm -rf /\n"
		"EOF\n"
		"EXPECT=<<EOF\n"
		"fixed\n"
		"result\n"
		"for\n"
		"0\n"
		"EOF\n"
		"RUN\n"
		"\n"
		"NAME=singleline0\n"
		"FILE==\n"
		"CMDS=<<EOF\n"
		"rm -rf\n"
		"EOF\n"
		"EXPECT=<<EOF\n"
		"fixed\n"
		"result\n"
		"for\n"
		"1\n"
		"EOF\n"
		"RUN\n"
		"\n"
		"NAME=multiline1\n"
		"FILE==\n"
		"CMDS=<<EOF\n"
		"rm -rf\n"
		"EOF\n"
		"EXPECT=<<EOF\n"
		"fixed\n"
		"result\n"
		"for\n"
		"2\n"
		"EOF\n"
		"RUN\n"
		"\n"
		"NAME=singleline1\n"
		"FILE==\n"
		"CMDS=<<EOF\n"
		"rm -rf\n"
		"EOF\n"
		"EXPECT=<<EOF\n"
		"fixed\n"
		"result\n"
		"for\n"
		"3\n"
		"EOF\n"
		"RUN",
		"fixed contents");

	free(content);

	rz_test_test_database_free(db);
	mu_end;
}

bool test_rz_test_check_json_test(void) {
	RzSubprocessOutput out = { 0 };
	out.out = (ut8 *)"{\"a\":1}\n[2,3]\n";
	out.out_len = (int)strlen((const char *)out.out);
	out.err = (ut8 *)"";
	out.ret = 0;
	mu_assert_true(rz_test_check_json_test(&out, NULL), "valid json stream accepted");

	out.out = (ut8 *)"this is not json lol";
	out.out_len = (int)strlen((const char *)out.out);
	mu_assert_false(rz_test_check_json_test(&out, NULL), "invalid json rejected");

	// Embedded NUL bytes in subprocess stdout must be rejected by rz_test_check_json_test().
	ut8 nul_out[] = { '{', '}', '\0', 'x' };
	out.out = nul_out;
	out.out_len = sizeof(nul_out);
	mu_assert_false(rz_test_check_json_test(&out, NULL), "embedded NUL byte rejected");
	mu_end;
}

bool test_rz_test_crlf2lf_buf(void) {
	// CRLF normalization must shrink out_len so rz_test_check_json_test() accepts the output.
	ut8 crlf_json[] = "{\"a\":1}\r\n[2,3]\r\n";
	int len = (int)strlen((const char *)crlf_json);
	rz_test_crlf2lf_buf(crlf_json, &len);
	mu_assert_streq((const char *)crlf_json, "{\"a\":1}\n[2,3]\n", "crlf normalized");
	mu_assert_eq(len, 14, "out_len updated after crlf strip");
	RzSubprocessOutput out = { 0 };
	out.out = crlf_json;
	out.out_len = len;
	out.err = (ut8 *)"";
	out.ret = 0;
	mu_assert_true(rz_test_check_json_test(&out, NULL), "normalized CRLF json accepted");

	// Embedded NUL bytes must be preserved across CRLF normalization and rejected.
	ut8 nul_crlf[] = { '{', '}', '\0', '\r', '\n', 'x', '\0' };
	int nul_len = 6;
	rz_test_crlf2lf_buf(nul_crlf, &nul_len);
	mu_assert_eq(nul_len, 5, "embedded NUL length updated");
	out.out = nul_crlf;
	out.out_len = nul_len;
	mu_assert_false(rz_test_check_json_test(&out, NULL), "embedded NUL still rejected after crlf");

	// Trailing bare CR and edge inputs must not read out of bounds.
	ut8 bare_cr[] = "a\r\r\nb\r";
	int cr_len = (int)strlen((const char *)bare_cr);
	rz_test_crlf2lf_buf(bare_cr, &cr_len);
	mu_assert_streq((const char *)bare_cr, "a\r\nb\r", "bare CR preserved");
	mu_assert_eq(cr_len, 5, "bare CR length");

	int zero = 0;
	mu_assert_null(rz_test_crlf2lf_buf(NULL, &zero), "NULL buffer returns NULL");
	ut8 str_crlf[] = "hello\r\nworld\r\n";
	mu_assert_streq((const char *)rz_test_crlf2lf_buf(str_crlf, NULL), "hello\nworld\n", "NULL len normalizes NUL-terminated string");
	mu_assert_eq(rz_test_crlf2lf_buf(bare_cr, &zero), bare_cr, "zero len returns buf unchanged");
	mu_end;
}

static int stub_asm_init_calls = 0;
static int stub_asm_fini_calls = 0;

static bool stub_asm_init(void **user) {
	stub_asm_init_calls++;
	if (stub_asm_init_calls > 1) {
		return false;
	}
	*user = (void *)(uintptr_t)0x1234;
	return true;
}

static bool stub_asm_fini(void *user) {
	stub_asm_fini_calls++;
	return user != NULL;
}

static int stub_analysis_init_calls = 0;
static int stub_analysis_fini_calls = 0;

static bool stub_analysis_init(void **user) {
	stub_analysis_init_calls++;
	if (stub_analysis_init_calls > 1) {
		return false;
	}
	*user = (void *)(uintptr_t)0x5678;
	return true;
}

static bool stub_analysis_fini(void *user) {
	stub_analysis_fini_calls++;
	return user != NULL;
}

static int stub_il_op_err(RzAnalysis *analysis, RzAnalysisOp *op, ut64 addr, const ut8 *data, int len, RzAnalysisOpMask mask) {
	op->size = 1;
	if (data[0] == 0x00) {
		return 0; // trigger rz_analysis_op <= 0
	}
	if (mask & RZ_ANALYSIS_OP_MASK_IL) {
		if (data[0] == 0x01) {
			// Invalid IL: assigns 8-bit bitvector to 32-bit register variable.
			op->il_op = rz_il_op_new_set("r0", false, rz_il_op_new_bitv_from_ut64(8, 0));
		}
	}
	return 1;
}

static char *stub_reg_profile(RzAnalysis *analysis) {
	return rz_str_dup("=PC r0\ngpr r0 .32 0 0\n");
}

static RzAnalysisILConfig *stub_il_config_valid(RzAnalysis *analysis) {
	return rz_analysis_il_config_new(32, false, 32);
}

static int stub_asm_disasm_noop(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	rz_asm_op_set_asm(op, "nop");
	return op->size = 1;
}

bool test_rz_asm_plugin_reset(void) {
	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "rz_asm_new");

	// Reset with no active plugin is a no-op returning true.
	mu_assert_true(rz_asm_plugin_reset(a), "reset with no cur");

	// Plugin without init/fini returns true.
	mu_assert_true(rz_asm_use(a, "null"), "use null");
	mu_assert_true(rz_asm_plugin_reset(a), "reset null plugin");

	// Stateful plugin (arm 16-bit Thumb IT block): resetting clears pending IT state.
	mu_assert_true(rz_asm_use(a, "arm"), "use arm");
	mu_assert_true(rz_asm_set_bits(a, 16), "set bits 16");
	const ut8 it_bytes[2] = { 0x0c, 0xbf }; // ite eq
	const ut8 mov_bytes[2] = { 0x01, 0x20 }; // movs r0, 1 (outside IT) / moveq r0, 1 (inside IT)
	RzAsmCode *c1 = rz_asm_mdisassemble(a, it_bytes, sizeof(it_bytes));
	mu_assert_notnull(c1, "disasm ite eq");
	rz_str_trim(c1->assembly);
	mu_assert_streq(c1->assembly, "ite eq", "first op is ite eq");
	rz_asm_code_free(c1);

	mu_assert_true(rz_asm_plugin_reset(a), "reset arm plugin");
	RzAsmCode *c2 = rz_asm_mdisassemble(a, mov_bytes, sizeof(mov_bytes));
	mu_assert_notnull(c2, "disasm movs after reset");
	rz_str_trim(c2->assembly);
	mu_assert_streq(c2->assembly, "movs r0, 1", "IT state cleared after reset");
	rz_asm_code_free(c2);

	// Plugin with init but no fini returns true (no resettable fini).
	RzAsmPlugin init_only_plugin = {
		.name = "test_init_only",
		.arch = "test_init_only",
		.bits = 32,
		.init = stub_asm_init,
	};
	stub_asm_init_calls = 0;
	mu_assert_true(rz_asm_plugin_add(a, &init_only_plugin), "add init-only asm plugin");
	mu_assert_true(rz_asm_use(a, "test_init_only"), "use init-only asm plugin");
	mu_assert_true(rz_asm_plugin_reset(a), "reset init-only plugin is no-op");
	rz_asm_plugin_del(a, &init_only_plugin);

	// Reinit failure path returns false and clears a->cur.
	RzAsmPlugin fail_plugin = {
		.name = "test_reset_fail",
		.arch = "test_reset_fail",
		.bits = 32,
		.init = stub_asm_init,
		.fini = stub_asm_fini,
	};
	stub_asm_init_calls = 0;
	stub_asm_fini_calls = 0;
	mu_assert_true(rz_asm_plugin_add(a, &fail_plugin), "add fail asm plugin");
	mu_assert_true(rz_asm_use(a, "test_reset_fail"), "use fail asm plugin");
	mu_assert_eq(stub_asm_init_calls, 1, "init called once");
	mu_assert_false(rz_asm_plugin_reset(a), "reset fails when reinit fails");
	mu_assert_eq(stub_asm_fini_calls, 1, "fini called on reset");
	mu_assert_eq(stub_asm_init_calls, 2, "reinit attempted");
	mu_assert_null(rz_asm_plugin_current(a), "cur cleared after reinit failure");
	rz_asm_plugin_del(a, &fail_plugin);

	rz_asm_free(a);
	mu_end;
}

bool test_rz_analysis_plugin_reset(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "rz_analysis_new");

	mu_assert_true(rz_analysis_plugin_reset(analysis), "reset with no cur");

	mu_assert_true(rz_analysis_use(analysis, "null"), "use null analysis");
	mu_assert_true(rz_analysis_plugin_reset(analysis), "reset null analysis plugin");

	mu_assert_true(rz_analysis_use(analysis, "arm"), "use arm analysis");
	mu_assert_true(rz_analysis_set_bits(analysis, 16), "set arm 16 bits");
	const ut8 it_bytes[2] = { 0x0c, 0xbf }; // ite eq
	const ut8 mov_bytes[2] = { 0x01, 0x20 }; // movs r0, 1
	RzAnalysisOp op = { 0 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, it_bytes, sizeof(it_bytes), RZ_ANALYSIS_OP_MASK_IL), 2, "lift ite eq");
	rz_analysis_op_fini(&op);

	mu_assert_true(rz_analysis_plugin_reset(analysis), "reset arm analysis plugin");
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, mov_bytes, sizeof(mov_bytes), RZ_ANALYSIS_OP_MASK_IL), 2, "lift movs after reset");
	mu_assert_notnull(op.il_op, "il_op present");
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	rz_il_op_effect_stringify(op.il_op, &sb, false);
	// Outside an IT block movs r0, 1 is NOT wrapped in (branch (var zf) ...).
	mu_assert_false(rz_str_startswith(rz_strbuf_get(&sb), "(branch"), "analysis IT state cleared");
	rz_strbuf_fini(&sb);
	rz_analysis_op_fini(&op);

	RzAnalysisPlugin fail_plugin = {
		.name = "test_analysis_reset_fail",
		.arch = "test_analysis_reset_fail",
		.bits = 32,
		.init = stub_analysis_init,
		.fini = stub_analysis_fini,
	};
	stub_analysis_init_calls = 0;
	stub_analysis_fini_calls = 0;
	mu_assert_true(rz_analysis_plugin_add(analysis, &fail_plugin), "add fail analysis plugin");
	mu_assert_true(rz_analysis_use(analysis, "test_analysis_reset_fail"), "use fail analysis plugin");
	mu_assert_eq(stub_analysis_init_calls, 1, "analysis init called once");
	mu_assert_false(rz_analysis_plugin_reset(analysis), "analysis reset fails when reinit fails");
	mu_assert_eq(stub_analysis_fini_calls, 1, "analysis fini called on reset");
	mu_assert_eq(stub_analysis_init_calls, 2, "analysis reinit attempted");
	mu_assert_null(rz_analysis_plugin_current(analysis), "analysis cur cleared after reinit failure");
	rz_analysis_plugin_del(analysis, &fail_plugin);

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_test_asm_pool_basic(void) {
	rz_test_asm_pool_free(NULL);

	RzTestAsmPool *pool = rz_test_asm_pool_new();
	mu_assert_notnull(pool, "rz_test_asm_pool_new");

	RzTestRunConfig cfg = {
		.timeout_ms = 10000,
		.asm_pool = pool,
	};

	// Assemble + disassemble x86_32 with default arch/bits (NULL / 0).
	ut8 push_bytes[] = { 0xff, 0x70, 0x08 };
	RzAsmTest t_x86 = {
		.arch = NULL,
		.bits = 0,
		.mode = RZ_ASM_TEST_MODE_ASSEMBLE | RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "push dword [eax+0x08]",
		.bytes = push_bytes,
		.bytes_size = sizeof(push_bytes),
	};
	RzAsmTestOutput *out = rz_test_run_asm_test(&cfg, &t_x86);
	mu_assert_notnull(out, "x86 out");
	mu_assert_eq(out->as_ret, 0, "x86 as_ret");
	mu_assert_eq(out->disas_ret, 0, "x86 disas_ret");
	mu_assert_eq(out->bytes_size, sizeof(push_bytes), "x86 bytes_size");
	mu_assert_memeq(out->bytes, push_bytes, sizeof(push_bytes), "x86 assembled bytes");
	mu_assert_streq(out->disasm, "push dword [eax+0x08]", "x86 disasm");
	rz_test_asm_test_output_free(out);

	// Assemble x86 SIB with scale + displacement (exercises asm_x86_nz.c non-strtok parser).
	ut8 sib_bytes[] = { 0xc6, 0x44, 0x08, 0x0f, 0x00 }; // mov byte [eax+ecx*1+0x0f], 0x00
	RzAsmTest t_sib = {
		.arch = "x86",
		.bits = 32,
		.mode = RZ_ASM_TEST_MODE_ASSEMBLE | RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "mov byte [eax+ecx*1+0x0f], 0x00",
		.bytes = sib_bytes,
		.bytes_size = sizeof(sib_bytes),
	};
	out = rz_test_run_asm_test(&cfg, &t_sib);
	mu_assert_notnull(out, "sib out");
	mu_assert_true(rz_test_check_asm_test(out, &t_sib), "sib check");
	rz_test_asm_test_output_free(out);

	// Assemble error + disassemble empty bytes error paths.
	ut8 empty_bytes[1] = { 0 };
	RzAsmTest t_err = {
		.arch = "x86",
		.bits = 32,
		.mode = RZ_ASM_TEST_MODE_ASSEMBLE | RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "not_a_real_x86_mnemonic_xyz",
		.bytes = empty_bytes,
		.bytes_size = 0,
	};
	out = rz_test_run_asm_test(&cfg, &t_err);
	mu_assert_notnull(out, "err out");
	mu_assert_eq(out->as_ret, 1, "bad mnemonic as_ret");
	mu_assert_null(out->bytes, "bad mnemonic bytes");
	mu_assert_eq(out->disas_ret, 1, "empty disas_ret");
	mu_assert_null(out->disasm, "empty disasm");
	rz_test_asm_test_output_free(out);

	// Stateful arm 16-bit Thumb IT block + IL lifting + IL VM cache hit.
	ut8 it_bytes[] = { 0x0c, 0xbf };
	RzAsmTest t_arm_it = {
		.arch = "arm",
		.bits = 16,
		.mode = RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "ite eq",
		.bytes = it_bytes,
		.bytes_size = sizeof(it_bytes),
		.il = "nop",
	};
	out = rz_test_run_asm_test(&cfg, &t_arm_it);
	mu_assert_notnull(out, "arm it out");
	mu_assert_true(rz_test_check_asm_test(out, &t_arm_it), "arm it check");
	rz_test_asm_test_output_free(out);

	ut8 mov_bytes[] = { 0x01, 0x20 };
	RzAsmTest t_arm_mov = {
		.arch = "arm",
		.bits = 16,
		.mode = RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "movs r0, 1",
		.bytes = mov_bytes,
		.bytes_size = sizeof(mov_bytes),
		.il = "(seq (set r0 (bv 32 0x1)) (set zf (is_zero (var r0))) (set nf (msb (var r0))))",
	};
	out = rz_test_run_asm_test(&cfg, &t_arm_mov);
	mu_assert_notnull(out, "arm mov out");
	mu_assert_eq(out->il_ret, 0, "arm mov il_ret");
	mu_assert_streq(out->disasm, "movs r0, 1", "arm mov disasm unaffected by prior IT");
	mu_assert_false(rz_str_startswith(out->il, "(branch"), "arm mov IL unaffected by prior IT");
	rz_test_asm_test_output_free(out);

	// IL cache miss (switch arch) + big-endian warning on little-only arch + unlifted IL error.
	ut8 nop_x86[] = { 0x90 };
	RzAsmTest t_x86_il_be = {
		.arch = "x86",
		.bits = 32,
		.mode = RZ_ASM_TEST_MODE_DISASSEMBLE | RZ_ASM_TEST_MODE_BIG_ENDIAN,
		.disasm = "nop",
		.bytes = nop_x86,
		.bytes_size = sizeof(nop_x86),
		.il = "nop",
	};
	out = rz_test_run_asm_test(&cfg, &t_x86_il_be);
	mu_assert_notnull(out, "x86 be il out");
	mu_assert_eq(out->il_ret, 0, "x86 nop il_ret");
	mu_assert_true(RZ_STR_ISNOTEMPTY(out->il_err), "big-endian warning recorded in il_err");
	rz_test_asm_test_output_free(out);

	// Unsupported IL bit-width must reset analysis bits to 32 instead of keeping stale 64-bit state.
	ut8 push_reg_x86[] = { 0x50 };
	RzAsmTest t_x86_64_il = {
		.arch = "x86",
		.bits = 64,
		.mode = RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "push rax",
		.bytes = push_reg_x86,
		.bytes_size = sizeof(push_reg_x86),
		.il = "(seq (set rsp (- (var rsp) (bv 64 0x8))) (storew 0 (var rsp) (var rax)))",
	};
	out = rz_test_run_asm_test(&cfg, &t_x86_64_il);
	mu_assert_notnull(out, "x86_64 il out");
	mu_assert_eq(out->il_ret, 0, "x86_64 push rax il_ret");
	mu_assert_notnull(strstr(out->il, "rsp"), "x86_64 IL uses rsp");
	rz_test_asm_test_output_free(out);

	RzAsmTest t_x86_badbits_il = {
		.arch = "x86",
		.bits = 128,
		.mode = RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "push eax",
		.bytes = push_reg_x86,
		.bytes_size = sizeof(push_reg_x86),
		.il = "(seq (set esp (- (var esp) (bv 32 0x4))) (storew 0 (var esp) (var eax)))",
	};
	out = rz_test_run_asm_test(&cfg, &t_x86_badbits_il);
	mu_assert_notnull(out, "x86 unsupported bits il out");
	mu_assert_eq(out->il_ret, 0, "x86 unsupported bits il_ret");
	mu_assert_streq(out->disasm, "push eax", "x86 unsupported bits falls back to 32-bit disasm");
	mu_assert_notnull(strstr(out->il, "esp"), "x86 unsupported bits IL falls back to 32-bit esp");
	mu_assert_null(strstr(out->il, "rsp"), "x86 unsupported bits IL does not carry stale 64-bit rsp");
	mu_assert_eq(rz_pvector_len(&pool->all_workers), 1, "single worker reused across sequential tests");
	mu_assert_eq(rz_pvector_len(&pool->free_workers), 1, "worker returned to free list");
	rz_test_asm_test_output_free(out);

	// Arch without IL lifting reports il_failed = true and il_err.
	ut8 chip8_bytes[] = { 0x00, 0xe0 };
	RzAsmTest t_no_il = {
		.arch = "chip8",
		.bits = 32,
		.mode = RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "cls",
		.bytes = chip8_bytes,
		.bytes_size = sizeof(chip8_bytes),
		.il = "nop",
	};
	out = rz_test_run_asm_test(&cfg, &t_no_il);
	mu_assert_notnull(out, "no_il out");
	mu_assert_true(out->il_failed, "no_il failed");
	mu_assert_eq(out->il_ret, 1, "no_il ret");
	mu_assert_true(RZ_STR_ISNOTEMPTY(out->il_err), "no_il err");
	rz_test_asm_test_output_free(out);

	// ARC 32-bit serialized path with non-zero offset.
	ut8 arc_bytes[] = { 0x20, 0x04, 0x00, 0x20 }; // b.d 0x000020a0 at 0x207c
	RzAsmTest t_arc = {
		.arch = "arc",
		.bits = 32,
		.mode = RZ_ASM_TEST_MODE_DISASSEMBLE,
		.offset = 0x207c,
		.disasm = "b.d 0x000020a0",
		.bytes = arc_bytes,
		.bytes_size = sizeof(arc_bytes),
	};
	out = rz_test_run_asm_test(&cfg, &t_arc);
	mu_assert_notnull(out, "arc out");
	mu_assert_true(rz_test_check_asm_test(out, &t_arc), "arc check");
	rz_test_asm_test_output_free(out);

	// TMS320 c28x reuses its immutable decode index across consecutive tests.
	ut8 c28x_bytes[] = { 0x06, 0x00 }; // lretr
	RzAsmTest t_c28x = {
		.arch = "tms320",
		.cpu = "c28x",
		.bits = 32,
		.mode = RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "lretr",
		.bytes = c28x_bytes,
		.bytes_size = sizeof(c28x_bytes),
		.il = "(seq (set rt (var rpc)) (set sp (- (var sp) (bv 16 0x1))) (set hi (cast 32 false (loadw 0 16 (* (cast 32 false (var sp)) (bv 32 0x2))))) (set sp (- (var sp) (bv 16 0x1))) (set np (& (| (<< (var hi) (bv 6 0x10) false) (cast 32 false (loadw 0 16 (* (cast 32 false (var sp)) (bv 32 0x2))))) (bv 32 0x3fffff))) (set rpc (var np)) (jmp (* (cast 32 false (var rt)) (bv 32 0x2))))",
	};
	for (int i = 0; i < 2; i++) {
		out = rz_test_run_asm_test(&cfg, &t_c28x);
		mu_assert_notnull(out, "c28x out");
		mu_assert_true(rz_test_check_asm_test(out, &t_c28x), "c28x check");
		rz_test_asm_test_output_free(out);
	}

	// Unknown arch returns false from asm_run_in_process (signals subprocess fallback).
	RzAsmTest t_unknown = {
		.arch = "nonexistent_external_plugin",
		.bits = 32,
		.mode = RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "nop",
		.bytes = nop_x86,
		.bytes_size = sizeof(nop_x86),
	};
	RzAsmTestOutput fallback_out = { 0 };
	mu_assert_false(asm_run_in_process(pool, &t_unknown, &fallback_out), "unknown arch falls back");

	// IL error paths: rz_analysis_op <= 0, missing IL VM config, and IL validation failure.
	RzAsmPlugin stub_asm_novm = {
		.name = "stub_il_novm",
		.arch = "stub_il_novm",
		.bits = 32,
		.disassemble = stub_asm_disasm_noop,
	};
	RzAnalysisPlugin stub_an_novm = {
		.name = "stub_il_novm",
		.arch = "stub_il_novm",
		.bits = 32,
		.op = stub_il_op_err,
	};
	RzAsmPlugin stub_asm_badval = {
		.name = "stub_il_badval",
		.arch = "stub_il_badval",
		.bits = 32,
		.disassemble = stub_asm_disasm_noop,
	};
	RzAnalysisPlugin stub_an_badval = {
		.name = "stub_il_badval",
		.arch = "stub_il_badval",
		.bits = 32,
		.op = stub_il_op_err,
		.get_reg_profile = stub_reg_profile,
		.il_config = stub_il_config_valid,
	};
	RzTestAsmWorker *w = asm_pool_acquire(pool);
	mu_assert_notnull(w, "acquire worker for stub plugins");
	rz_asm_plugin_add(w->a, &stub_asm_novm);
	rz_analysis_plugin_add(w->analysis, &stub_an_novm);
	rz_asm_plugin_add(w->a, &stub_asm_badval);
	rz_analysis_plugin_add(w->analysis, &stub_an_badval);
	asm_pool_release(pool, w);

	ut8 zero_b[1] = { 0x00 };
	ut8 one_b[1] = { 0x01 };
	RzAsmTest t_op_fail = {
		.arch = "stub_il_novm",
		.bits = 32,
		.mode = RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "nop",
		.bytes = zero_b,
		.bytes_size = 1,
		.il = "nop",
	};
	out = rz_test_run_asm_test(&cfg, &t_op_fail);
	mu_assert_notnull(out, "op_fail out");
	mu_assert_true(out->il_failed, "op_fail il_failed");
	mu_assert_streq(out->il_err, "Invalid", "op_fail err");
	rz_test_asm_test_output_free(out);

	RzAsmTest t_novm = {
		.arch = "stub_il_novm",
		.bits = 32,
		.mode = RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "nop",
		.bytes = one_b,
		.bytes_size = 1,
		.il = "nop",
	};
	out = rz_test_run_asm_test(&cfg, &t_novm);
	mu_assert_notnull(out, "novm out");
	mu_assert_true(out->il_failed, "novm il_failed");
	mu_assert_streq(out->il_err, "Failed to initialize IL VM for this architecture.", "novm err");
	rz_test_asm_test_output_free(out);

	RzAsmTest t_badval = {
		.arch = "stub_il_badval",
		.bits = 32,
		.mode = RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "nop",
		.bytes = one_b,
		.bytes_size = 1,
		.il = "nop",
	};
	out = rz_test_run_asm_test(&cfg, &t_badval);
	mu_assert_notnull(out, "badval out");
	mu_assert_true(out->il_failed, "badval il_failed");
	mu_assert_true(rz_str_startswith(out->il_err, "IL Validation failed:"), "badval err");
	rz_test_asm_test_output_free(out);

	rz_test_asm_pool_free(pool);
	mu_end;
}

typedef struct {
	RzTestRunConfig *cfg;
	int tid;
	bool ok;
} AsmPoolStressCtx;

static void *asm_pool_stress_worker(void *user) {
	AsmPoolStressCtx *ctx = user;
	ctx->ok = true;

	ut8 sib_bytes[] = { 0xc6, 0x44, 0x08, 0x0f, 0x00 };
	RzAsmTest t_sib = {
		.arch = "x86",
		.bits = 32,
		.mode = RZ_ASM_TEST_MODE_ASSEMBLE | RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "mov byte [eax+ecx*1+0x0f], 0x00",
		.bytes = sib_bytes,
		.bytes_size = sizeof(sib_bytes),
	};
	ut8 arc_bytes[] = { 0x20, 0x04, 0x00, 0x20 };
	RzAsmTest t_arc = {
		.arch = "arc",
		.bits = 32,
		.mode = RZ_ASM_TEST_MODE_DISASSEMBLE,
		.offset = 0x207c,
		.disasm = "b.d 0x000020a0",
		.bytes = arc_bytes,
		.bytes_size = sizeof(arc_bytes),
	};
	ut8 arm_bytes[] = { 0x8b, 0x46 };
	RzAsmTest t_arm = {
		.arch = "arm",
		.bits = 16,
		.mode = RZ_ASM_TEST_MODE_ASSEMBLE | RZ_ASM_TEST_MODE_DISASSEMBLE,
		.disasm = "mov fp, r1",
		.bytes = arm_bytes,
		.bytes_size = sizeof(arm_bytes),
		.il = "(set r11 (var r1))",
	};

	RzAsmTest *cases[] = { &t_sib, &t_arc, &t_arm };
	for (int iter = 0; iter < 30; iter++) {
		RzAsmTest *t = cases[(iter + ctx->tid) % RZ_ARRAY_SIZE(cases)];
		RzAsmTestOutput *out = rz_test_run_asm_test(ctx->cfg, t);
		if (!out || !rz_test_check_asm_test(out, t)) {
			ctx->ok = false;
		}
		rz_test_asm_test_output_free(out);
		if (!ctx->ok) {
			break;
		}
	}
	return NULL;
}

bool test_rz_test_asm_pool_concurrent(void) {
	RzTestAsmPool *pool = rz_test_asm_pool_new();
	mu_assert_notnull(pool, "rz_test_asm_pool_new");
	RzTestRunConfig cfg = {
		.timeout_ms = 10000,
		.asm_pool = pool,
	};

	const int n_threads = 6;
	RzThread *threads[6] = { 0 };
	AsmPoolStressCtx ctxs[6] = { 0 };
	for (int i = 0; i < n_threads; i++) {
		ctxs[i].cfg = &cfg;
		ctxs[i].tid = i;
		threads[i] = rz_th_new(asm_pool_stress_worker, &ctxs[i]);
		mu_assert_notnull(threads[i], "rz_th_new");
	}
	bool all_ok = true;
	for (int i = 0; i < n_threads; i++) {
		rz_th_wait(threads[i]);
		rz_th_free(threads[i]);
		if (!ctxs[i].ok) {
			all_ok = false;
		}
	}

	rz_test_asm_pool_free(pool);
	mu_assert_true(all_ok, "all concurrent workers passed");
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_test_database_load_cmd);
	mu_run_test(test_rz_test_fix);
	mu_run_test(test_rz_test_check_json_test);
	mu_run_test(test_rz_test_crlf2lf_buf);
	mu_run_test(test_rz_asm_plugin_reset);
	mu_run_test(test_rz_analysis_plugin_reset);
	mu_run_test(test_rz_test_asm_pool_basic);
	mu_run_test(test_rz_test_asm_pool_concurrent);
	return tests_passed != tests_run;
}

mu_main(all_tests)