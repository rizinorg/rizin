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

bool test_rz_test_strict_stderr(void) {
	RzCmdTest *test = rz_test_cmd_test_new();
	test->expect.value = rz_str_dup("ok\n");
	test->exit_status.value = 0;

	RzSubprocessOutput out = { 0 };
	out.out = (ut8 *)"ok\n";
	out.out_len = 3;
	out.err = (ut8 *)"ERROR: unexpected warning\n";
	out.err_len = strlen((const char *)out.err);
	out.ret = 0;

	mu_assert_true(rz_test_check_cmd_test(&out, test, false), "default mode ignores unexpected stderr");
	mu_assert_false(rz_test_check_cmd_test(&out, test, true), "strict stderr rejects unexpected stderr");

	out.err = (ut8 *)"";
	out.err_len = 0;
	mu_assert_true(rz_test_check_cmd_test(&out, test, true), "strict stderr passes on empty stderr");

	out.err = (ut8 *)"expected error\n";
	out.err_len = strlen((const char *)out.err);
	test->expect_err.value = rz_str_dup("expected error\n");
	mu_assert_true(rz_test_check_cmd_test(&out, test, true), "strict stderr passes when EXPECT_ERR matches");

	// interact_fix_cmd must refuse to silently succeed under -E when EXPECT_ERR is omitted and stderr is non-empty.
	RZ_FREE(test->expect_err.value);
	RzTest wrapped = { 0 };
	wrapped.type = RZ_TEST_TYPE_CMD;
	wrapped.cmd_test = test;
	RzTestResultInfo res = { 0 };
	res.test = &wrapped;
	res.proc_out = &out;
	RzPVector fixups;
	rz_pvector_init(&fixups, NULL);
	mu_assert_false(interact_fix_cmd(&res, &fixups, true), "interact_fix_cmd refuses unexpected stderr under -E");
	rz_pvector_fini(&fixups);

	rz_test_cmd_test_free(test);
	mu_end;
}

bool test_rz_test_fail_on_fixed_exit_code(void) {
	RzTestState st = { 0 };
	st.ok_count = 10;
	st.fx_count = 1;

	st.fail_on_fixed = false;
	mu_assert_eq(rz_test_compute_exit_code(&st, -1, -1), 0, "default ignores FX > 0");

	st.fail_on_fixed = true;
	mu_assert_eq(rz_test_compute_exit_code(&st, -1, -1), 1, "-W fails when FX > 0");
	mu_assert_eq(rz_test_compute_exit_code(&st, 10, -1), 1, "-W fails when FX > 0 even with matching -s");
	mu_assert_eq(rz_test_compute_exit_code(&st, 0, -1), 1, "-W fails when FX > 0 even with -s 0");
	mu_assert_eq(rz_test_compute_exit_code(&st, -1, 0), 1, "-W fails when FX > 0 even with -x 0");
	st.xx_count = 1;
	mu_assert_eq(rz_test_compute_exit_code(&st, 10, 1), 1, "-W fails when FX > 0 even with matching -s and -x");

	st.xx_count = 0;
	st.fx_count = 0;
	mu_assert_eq(rz_test_compute_exit_code(&st, -1, -1), 0, "-W passes when FX == 0 and XX == 0");

	st.xx_count = 1;
	mu_assert_eq(rz_test_compute_exit_code(&st, -1, -1), 1, "fails when XX > 0");
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_test_database_load_cmd);
	mu_run_test(test_rz_test_fix);
	mu_run_test(test_rz_test_check_json_test);
	mu_run_test(test_rz_test_crlf2lf_buf);
	mu_run_test(test_rz_test_strict_stderr);
	mu_run_test(test_rz_test_fail_on_fixed_exit_code);
	return tests_passed != tests_run;
}

mu_main(all_tests)