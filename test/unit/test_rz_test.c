// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#define main not_main
#include "../../binrz/rz-test/rz-test.c"
#include "../../binrz/rz-test/load.c"
#include "../../binrz/rz-test/run.c"
#undef main

#include <rz_main.h>
#include "minunit.h"
#if __WINDOWS__
#include <io.h>
#define test_dup   _dup
#define test_dup2  _dup2
#define test_close _close
#define test_write _write
#define test_lseek _lseek
#else
#include <fcntl.h>
#include <unistd.h>
#define test_dup   dup
#define test_dup2  dup2
#define test_close close
#define test_write write
#define test_lseek lseek
#endif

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

bool test_rz_test_cmd_batchable(void) {
	RzCmdTest *t = rz_test_cmd_test_new();
	t->file.value = strdup("=");
	t->cmds.value = strdup("echo hi\n?v 1+2");
	mu_assert_true(rz_test_cmd_test_batchable(t), "plain stateless cmd test should be batchable");

	t->args.value = strdup("-a x86 -b 32 -e bin.strings=false");
	mu_assert_true(rz_test_cmd_test_batchable(t), "safe arch/config args should be batchable");

	free(t->cmds.value);
	t->cmds.value = strdup("echo hi | head\necho foo~bar");
	mu_assert_true(rz_test_cmd_test_batchable(t), "plain pipe and grep ~ should remain batchable");

	free(t->args.value);
	t->args.value = strdup("-a x86 -d");
	mu_assert_false(rz_test_cmd_test_batchable(t), "-d debug flag must not be batched");

	free(t->args.value);
	t->args.value = strdup("-c echo");
	mu_assert_false(rz_test_cmd_test_batchable(t), "-c flag must not be batched");

	free(t->args.value);
	t->args.value = strdup("-i script.rz");
	mu_assert_false(rz_test_cmd_test_batchable(t), "-i flag must not be batched");

	free(t->args.value);
	t->args.value = strdup("-I pre.rz");
	mu_assert_false(rz_test_cmd_test_batchable(t), "-I flag must not be batched");

	free(t->args.value);
	t->args.value = strdup("-l plugin.so");
	mu_assert_false(rz_test_cmd_test_batchable(t), "-l flag must not be batched");

	free(t->args.value);
	t->args.value = strdup("-r profile.rr2");
	mu_assert_false(rz_test_cmd_test_batchable(t), "-r flag must not be batched");

	free(t->args.value);
	t->args.value = strdup("-R env=1");
	mu_assert_false(rz_test_cmd_test_batchable(t), "-R flag must not be batched");

	free(t->args.value);
	t->args.value = strdup("-e dir.home=/tmp");
	mu_assert_false(rz_test_cmd_test_batchable(t), "-e dir.home must not be batched");

	free(t->args.value);
	t->args.value = strdup("-e dir.tmp=/tmp");
	mu_assert_false(rz_test_cmd_test_batchable(t), "-e dir.tmp must not be batched");

	free(t->args.value);
	t->args.value = strdup("-e cfg.debug=true");
	mu_assert_false(rz_test_cmd_test_batchable(t), "-e cfg.debug must not be batched");

	free(t->args.value);
	t->args.value = NULL;
	t->tool.value = strdup("rz-bin");
	mu_assert_false(rz_test_cmd_test_batchable(t), "custom TOOL must not be batched");

	RZ_FREE(t->tool.value);
	t->timeout.set = true;
	t->timeout.value = 1200;
	mu_assert_false(rz_test_cmd_test_batchable(t), "explicit TIMEOUT must not be batched");

	t->timeout.set = false;
	free(t->cmds.value);
	t->cmds.value = strdup("echo a; !ls");
	mu_assert_false(rz_test_cmd_test_batchable(t), "shell escape ! must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("echo `!cmd`");
	mu_assert_false(rz_test_cmd_test_batchable(t), "backtick shell escape must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("echo $(!id)");
	mu_assert_false(rz_test_cmd_test_batchable(t), "$() substitution must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("echo a | !cat");
	mu_assert_false(rz_test_cmd_test_batchable(t), "pipe to ! must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("echo a && !cat");
	mu_assert_false(rz_test_cmd_test_batchable(t), "&& ! must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("echo a || !cat");
	mu_assert_false(rz_test_cmd_test_batchable(t), "|| ! must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("\"!ls\"");
	mu_assert_false(rz_test_cmd_test_batchable(t), "quoted ! must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("ood");
	mu_assert_false(rz_test_cmd_test_batchable(t), "ood must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("do");
	mu_assert_false(rz_test_cmd_test_batchable(t), "do must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("o dbg:///bin/ls");
	mu_assert_false(rz_test_cmd_test_batchable(t), "o dbg:// must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("e cfg.debug=true");
	mu_assert_false(rz_test_cmd_test_batchable(t), "e cfg.debug must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("e dir.home=/tmp");
	mu_assert_false(rz_test_cmd_test_batchable(t), "e dir.home must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("e dir.tmp=/tmp");
	mu_assert_false(rz_test_cmd_test_batchable(t), "e dir.tmp must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("L /tmp/plugin.so");
	mu_assert_false(rz_test_cmd_test_batchable(t), "L plugin loader must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup(". scripts/map_clean.rz");
	mu_assert_false(rz_test_cmd_test_batchable(t), "dot script loader must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("2 !ls");
	mu_assert_false(rz_test_cmd_test_batchable(t), "repeat-count space before ! must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("2\t!ls");
	mu_assert_false(rz_test_cmd_test_batchable(t), "repeat-count tab before ! must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("2 cd /tmp");
	mu_assert_false(rz_test_cmd_test_batchable(t), "repeat-count space before cd must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("cd /tmp");
	mu_assert_false(rz_test_cmd_test_batchable(t), "cd must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("q!");
	mu_assert_false(rz_test_cmd_test_batchable(t), "q! must not be batched");

	free(t->cmds.value);
	t->cmds.value = strdup("echo ok");
	free(t->file.value);
	t->file.value = strdup("-");
	mu_assert_false(rz_test_cmd_test_batchable(t), "stdin file '-' must not be batched");

	mu_assert_true(test_path_is_archos("db/archos/linux-x64/dbg_oo"), "posix archos path must be detected");
	mu_assert_true(test_path_is_archos("db\\archos\\windows-x64\\dbg"), "windows archos path must be detected");
	mu_assert_false(test_path_is_archos("db/cmd/cmd_math"), "regular cmd path is not archos");

	rz_test_cmd_test_free(t);
	mu_end;
}

bool test_rz_test_parse_worker_header(void) {
	int rc = -1;
	size_t olen = 0, elen = 0;
	mu_assert_true(parse_worker_result_header("RESULT 0 12 0", &rc, &olen, &elen), "valid zero-rc header");
	mu_assert_eq(rc, 0, "rc 0");
	mu_assert_eq(olen, 12, "out_len 12");
	mu_assert_eq(elen, 0, "err_len 0");

	mu_assert_true(parse_worker_result_header("RESULT 1 0 42", &rc, &olen, &elen), "valid non-zero rc header");
	mu_assert_eq(rc, 1, "rc 1");
	mu_assert_eq(olen, 0, "out_len 0");
	mu_assert_eq(elen, 42, "err_len 42");

	mu_assert_true(parse_worker_result_header("RESULT -1 0 0", &rc, &olen, &elen), "valid negative rc header");
	mu_assert_eq(rc, -1, "rc -1");

	mu_assert_false(parse_worker_result_header("BAD 0 0 0", &rc, &olen, &elen), "wrong prefix");
	mu_assert_false(parse_worker_result_header("RESULT 0 12", &rc, &olen, &elen), "missing err_len");
	mu_assert_false(parse_worker_result_header("RESULT 0 12 3 extra", &rc, &olen, &elen), "trailing garbage");
	mu_assert_false(parse_worker_result_header("RESULT 0 -1 0", &rc, &olen, &elen), "negative out_len");
	mu_assert_false(parse_worker_result_header("RESULT 0 0 -1", &rc, &olen, &elen), "negative err_len");
	mu_assert_false(parse_worker_result_header("RESULT 0 18446744073709551615 0", &rc, &olen, &elen), "overflow out_len");
	mu_assert_false(parse_worker_result_header("RESULT 0 2147483647 0", &rc, &olen, &elen), "INT_MAX out_len");
	mu_assert_false(parse_worker_result_header("RESULT  0 0", &rc, &olen, &elen), "double space missing field");
	mu_assert_false(parse_worker_result_header("RESULT  0 0 0", &rc, &olen, &elen), "leading space before rc");
	mu_end;
}

bool test_rz_test_batch_worker_helpers(void) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	RzPVector args;
	rz_pvector_init(&args, NULL);
	mu_assert_false(append_batch_item_args(&sb, &args), "empty args rejected");
	mu_assert_eq(rz_strbuf_length(&sb), 0, "empty args writes nothing");

	rz_pvector_push(&args, "-N");
	rz_pvector_push(&args, NULL);
	rz_pvector_push(&args, "echo hi");
	mu_assert_true(append_batch_item_args(&sb, &args), "non-empty args serialized");
	mu_assert_streq(rz_strbuf_get(&sb),
		"ITEM 3\nARG 2\n-N\nARG 0\n\nARG 7\necho hi\n",
		"batch item framing");
	rz_pvector_clear(&args);
	rz_strbuf_fini(&sb);

	// rz_test_rizin_worker_free(NULL) is a no-op; missing executable cleans up via rz_test_rizin_worker_free.
	rz_subprocess_init();
	rz_test_rizin_worker_free(NULL);
	RzTestRunConfig bad_cfg = {
		.bin_path = "/nonexistent_rz_test_bin_dir_for_unit_test",
		.timeout_ms = 5000,
	};
	char *orig_path = rz_sys_getenv("PATH");
	rz_sys_setenv("PATH", bad_cfg.bin_path);
	RzTestRizinWorker *bad_w = rz_test_rizin_worker_new(&bad_cfg);
	rz_test_rizin_worker_free(bad_w);

	// Non-batchable test takes direct rz_test_run_test() path without creating a worker.
	RzTestRizinWorker *worker = NULL;
	RzTest test = { 0 };
	test.type = RZ_TEST_TYPE_CMD;
	test.path = "db/archos/linux-x64/dummy";
	test.cmd_test = rz_test_cmd_test_new();
	test.cmd_test->name.value = strdup("non_batchable");
	test.cmd_test->file.value = strdup("=");
	test.cmd_test->cmds.value = strdup("echo ok");
	test.cmd_test->tool.value = strdup("nonexistent_rz_test_tool");
	RzTestResultInfo *res = rz_test_run_test_with_worker(&bad_cfg, &test, &worker);
	mu_assert_notnull(res, "non-batchable test returns result info");
	mu_assert_null(worker, "non-batchable test does not spawn worker");
	mu_assert_eq(res->result, RZ_TEST_RESULT_FAILED, "missing tool fails cleanly");
	rz_test_test_result_info_free(res);

	// Batchable test falls back to rz_test_run_test() when worker fails to respond.
	test.path = "db/cmd/dummy";
	RZ_FREE(test.cmd_test->tool.value);
	res = rz_test_run_test_with_worker(&bad_cfg, &test, &worker);
	rz_sys_setenv("PATH", orig_path);
	free(orig_path);
	mu_assert_notnull(res, "fallback path returns result info");
	mu_assert_null(worker, "worker slot cleared after worker failure");
	mu_assert_eq(res->result, RZ_TEST_RESULT_FAILED, "fallback with missing rizin fails cleanly");
	rz_test_test_result_info_free(res);

	rz_test_cmd_test_free(test.cmd_test);
	rz_subprocess_fini();
	mu_end;
}

static int run_batch_worker_io(const char *argv0, const char *input, size_t input_len, char **out_buf, size_t *out_len) {
	char *in_path = NULL;
	char *out_path = NULL;
	int in_fd = rz_file_mkstemp("rz-bw-test-in", &in_path);
	int out_fd = rz_file_mkstemp("rz-bw-test-out", &out_path);
	if (in_fd < 0 || out_fd < 0) {
		if (in_fd >= 0) {
			test_close(in_fd);
		}
		if (out_fd >= 0) {
			test_close(out_fd);
		}
		if (in_path) {
			rz_file_rm(in_path);
			free(in_path);
		}
		if (out_path) {
			rz_file_rm(out_path);
			free(out_path);
		}
		return -1;
	}
	if (input_len > 0) {
		size_t written = 0;
		while (written < input_len) {
			int w = (int)test_write(in_fd, input + written, (unsigned int)(input_len - written));
			if (w <= 0) {
				break;
			}
			written += (size_t)w;
		}
	}
	test_lseek(in_fd, 0, SEEK_SET);

	fflush(stdout);
	fflush(stderr);
	int saved_in = test_dup(0);
	int saved_out = test_dup(1);
	int saved_err = test_dup(2);
	test_dup2(in_fd, 0);
	test_dup2(out_fd, 1);
	test_close(in_fd);
	test_close(out_fd);
	clearerr(stdin);
	clearerr(stdout);
	clearerr(stderr);

	const char *argv[] = { argv0, "--batch-worker", NULL };
	int rc = rz_main_rizin(2, argv);

	fflush(stdout);
	fflush(stderr);
	test_dup2(saved_in, 0);
	test_dup2(saved_out, 1);
	test_dup2(saved_err, 2);
	test_close(saved_in);
	test_close(saved_out);
	test_close(saved_err);
	clearerr(stdin);
	clearerr(stdout);
	clearerr(stderr);

	if (out_buf) {
		*out_buf = rz_file_slurp(out_path, out_len);
	}
	rz_file_rm(in_path);
	rz_file_rm(out_path);
	free(in_path);
	free(out_path);
	return rc;
}

bool test_rz_main_batch_worker(void) {
	char *out = NULL;
	size_t out_len = 0;

	// Immediate EOF returns 0 with empty output.
	mu_assert_eq(run_batch_worker_io("rizin", "", 0, &out, &out_len), 0, "empty stdin returns 0");
	mu_assert_eq(out_len, 0, "empty stdin produces no output");
	RZ_FREE(out);

	// Valid multi-item session: CRLF framing, stdout+stderr, empty output, and >16KB chunked stdout.
	const char valid_req[] =
		"ITEM 4\r\n"
		"ARG 2\r\n-N\n"
		"ARG 3\r\n-qc\n"
		"ARG 20\r\necho hi; invalid_cmd\n"
		"ARG 1\r\n=\n"
		"ITEM 4\n"
		"ARG 2\n-N\n"
		"ARG 3\n-qc\n"
		"ARG 0\n\n"
		"ARG 1\n=\n"
		"ITEM 5\n"
		"ARG 2\n-N\n"
		"ARG 3\n-qc\n"
		"ARG 8\np8 10000\n"
		"ARG 13\n-escr.color=0\n"
		"ARG 14\nmalloc://10000\n";
	mu_assert_eq(run_batch_worker_io(NULL, valid_req, sizeof(valid_req) - 1, &out, &out_len),
		0, "valid batch worker session succeeds");
	mu_assert_notnull(out, "valid session output");
	mu_assert_notnull(strstr(out, "RESULT 0 3 "), "first item stdout length");
	mu_assert_notnull(strstr(out, "hi\n"), "first item stdout payload");
	mu_assert_notnull(strstr(out, "RESULT 0 0 0\n"), "empty item result");
	mu_assert_true(out_len > 20000, "large >16KB stdout copied across chunks");
	mu_assert_notnull(strstr(out, "RESULT 0 2000"), "large stdout header emitted");
	RZ_FREE(out);

	// Protocol framing error cases must all return 1 cleanly.
	const char *bad_cases[] = {
		"\n",
		"BAD 1\n",
		"ITEM 0\n",
		"ITEM abc\n",
		"ITEM 1x\n",
		"ITEM 999999\n",
		"ITEM 999999999999999999999999999999\n",
		"ITEM 1\n",
		"ITEM 1\nNOARG 2\n-v\n",
		"ITEM 1\nARG nope\n",
		"ITEM 1\nARG 10\nabc",
		"ITEM 1\nARG 2\n-v",
		"ITEM 1\nARG 2\n-vX",
		"ITEM 1\nARG 14\n--batch-worker\n",
		"ITEM 1111111111111111111111111111111111111111111111111111111111111111"
		"11111111111111111111111111111111111111111111111111111111111111111111\n",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad_cases); i++) {
		int rc = run_batch_worker_io("rizin", bad_cases[i], strlen(bad_cases[i]), &out, &out_len);
		mu_assert_eq(rc, 1, "malformed framing returns 1");
		RZ_FREE(out);
	}

	// Non-batch 2-arg invocation exercises the normal rz_main_rizin path.
	{
		char *v_out_path = NULL;
		int v_fd = rz_file_mkstemp("rz-bw-test-v", &v_out_path);
		mu_assert_true(v_fd >= 0, "temp file for -v");
		fflush(stdout);
		int saved_out = test_dup(1);
		test_dup2(v_fd, 1);
		test_close(v_fd);
		const char *v_argv[] = { "rizin", "-v", NULL };
		mu_assert_eq(rz_main_rizin(2, v_argv), 0, "rizin -v returns 0");
		fflush(stdout);
		test_dup2(saved_out, 1);
		test_close(saved_out);
		rz_file_rm(v_out_path);
		free(v_out_path);
	}

#if !__WINDOWS__
	// Closed / wrong-mode stdio descriptor failure paths return 1 without leaking fds.
	{
		fflush(stdout);
		fflush(stderr);
		int saved_in = test_dup(0);
		int saved_out = test_dup(1);
		int saved_err = test_dup(2);
		const char *bw_argv[] = { "rizin", "--batch-worker", NULL };

		// All stdio closed fails batch_dup(0/1/2).
		test_close(0);
		test_close(1);
		test_close(2);
		int rc_closed = rz_main_rizin(2, bw_argv);
		test_dup2(saved_in, 0);
		test_dup2(saved_out, 1);
		test_dup2(saved_err, 2);
		mu_assert_eq(rc_closed, 1, "closed stdio returns 1");

		// Closed stdin, stdout, or stderr individually fails batch_dup() cleanly without leaking fds.
		test_close(0);
		int rc_no_in = rz_main_rizin(2, bw_argv);
		test_dup2(saved_in, 0);
		mu_assert_eq(rc_no_in, 1, "closed stdin returns 1");

		test_close(1);
		int rc_no_out = rz_main_rizin(2, bw_argv);
		test_dup2(saved_out, 1);
		mu_assert_eq(rc_no_out, 1, "closed stdout returns 1");

		test_close(2);
		int rc_no_err = rz_main_rizin(2, bw_argv);
		test_dup2(saved_err, 2);
		mu_assert_eq(rc_no_err, 1, "closed stderr returns 1");

		test_dup2(saved_in, 0);
		test_dup2(saved_out, 1);
		test_dup2(saved_err, 2);
		test_close(saved_in);
		test_close(saved_out);
		test_close(saved_err);
		clearerr(stdin);
		clearerr(stdout);
		clearerr(stderr);
	}
#endif

	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_test_database_load_cmd);
	mu_run_test(test_rz_test_fix);
	mu_run_test(test_rz_test_check_json_test);
	mu_run_test(test_rz_test_crlf2lf_buf);
	mu_run_test(test_rz_test_cmd_batchable);
	mu_run_test(test_rz_test_parse_worker_header);
	mu_run_test(test_rz_test_batch_worker_helpers);
	mu_run_test(test_rz_main_batch_worker);
	return tests_passed != tests_run;
}

mu_main(all_tests)