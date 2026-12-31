// SPDX-FileCopyrightText: 2021 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "minunit.h"

static const RzCmdDescArg string_args[] = {
	{ .name = "s", .type = RZ_CMD_ARG_TYPE_STRING },
	{ 0 },
};
static const RzCmdDescHelp string_help = {
	.summary = "string help",
	.args = string_args,
};
static const RzCmdDescArg cmd_args[] = {
	{ .name = "c", .type = RZ_CMD_ARG_TYPE_CMD },
	{ 0 },
};
static const RzCmdDescHelp cmd_help = {
	.summary = "cmd help",
	.args = cmd_args,
};
static const RzCmdDescArg cmd_last_args[] = {
	{ .name = "c", .type = RZ_CMD_ARG_TYPE_CMD, .flags = RZ_CMD_ARG_FLAG_LAST },
	{ 0 },
};
static const RzCmdDescHelp cmd_last_help = {
	.summary = "cmd_last help",
	.args = cmd_last_args,
};
static const RzCmdDescArg cmd_last_opt_args[] = {
	{ .name = "c1", .type = RZ_CMD_ARG_TYPE_CMD },
	{ .name = "c2", .type = RZ_CMD_ARG_TYPE_CMD, .flags = RZ_CMD_ARG_FLAG_LAST, .optional = true },
	{ 0 },
};
static const RzCmdDescHelp cmd_last_opt_help = {
	.summary = "cmd_last help",
	.args = cmd_last_opt_args,
};

static const RzCmdDescArg no_args[] = {
	{ 0 },
};
static const RzCmdDescHelp fail_help = {
	.summary = "fail help",
	.args = no_args,
};
static const RzCmdDescHelp peek_help = {
	.summary = "peek help",
	.args = no_args,
};
static const RzCmdDescHelp quit_help = {
	.summary = "quit help",
	.args = no_args,
};

static RzCmdStatus peeked_status;

static RzCmdStatus string_handler(RzCore *core, int argc, const char **argv) {
	return argc == 2 ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR;
}

static RzCmdStatus cmd_handler(RzCore *core, int argc, const char **argv) {
	return argc == 2 ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR;
}

static RzCmdStatus cmd_last_handler(RzCore *core, int argc, const char **argv) {
	return argc == 2 ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR;
}

static RzCmdStatus cmd_last_with_at_handler(RzCore *core, int argc, const char **argv) {
	mu_assert_eq(argc, 2, "just one arg");
	mu_assert_streq(argv[1], "string hello \\@ 0xdeadbeef", "the command should be passed as argument");
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus cmd_last_opt_handler(RzCore *core, int argc, const char **argv) {
	if (argc >= 2) {
		mu_assert_streq(argv[1], "string 'hello everybody'", "first cmd, non optional, should be string");
	}
	if (argc == 3) {
		mu_assert_streq(argv[2], "cmd string\\ hello", "second cmd, optional, should be cmd");
		RzCmdStatus s = rz_core_cmd0_rzshell(core, argv[2]);
		mu_assert_eq(s, RZ_CMD_STATUS_OK, "cmd_last second arg should be executed well");
	}
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus fail_handler(RzCore *core, int argc, const char **argv) {
	return RZ_CMD_STATUS_ERROR;
}

static RzCmdStatus peek_handler(RzCore *core, int argc, const char **argv) {
	peeked_status = core->last_cmd_status;
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus quit_handler(RzCore *core, int argc, const char **argv) {
	return RZ_CMD_STATUS_EXIT;
}

static RzCmd *old_rcmd = NULL;

static RzCore *fake_core_new(void) {
	RzCore *core = rz_core_new();
	old_rcmd = core->rcmd;
	core->rcmd = rz_core_cmd_new(core, true);
	RzCmdDesc *root = rz_cmd_get_root(core->rcmd);
	rz_cmd_desc_argv_new(core->rcmd, root, "string", string_handler, &string_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "cmd", cmd_handler, &cmd_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "cmd_last", cmd_last_handler, &cmd_last_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "cmd_last_with_at", cmd_last_with_at_handler, &cmd_last_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "cmd_last_opt", cmd_last_opt_handler, &cmd_last_opt_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "fail", fail_handler, &fail_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "peek", peek_handler, &peek_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "quit", quit_handler, &quit_help);
	return core;
}

static void fake_core_free(RzCore *core) {
	rz_cmd_free(core->rcmd);
	core->rcmd = old_rcmd;
	rz_core_free(core);
}

static bool test_arg_cmd(void) {
	RzCore *core = fake_core_new();
	RzCmdStatus s = rz_core_cmd0_rzshell(core, "cmd \"string hello\"");
	mu_assert_eq(s, RZ_CMD_STATUS_OK, "argument cmd is passed");
	fake_core_free(core);
	mu_end;
}

static bool test_arg_cmd_last(void) {
	RzCore *core = fake_core_new();
	RzCmdStatus s = rz_core_cmd0_rzshell(core, "cmd_last string hello");
	mu_assert_eq(s, RZ_CMD_STATUS_OK, "argument cmd is passed as a single arg");
	fake_core_free(core);
	mu_end;
}

static bool test_arg_cmd_last_with_at(void) {
	RzCore *core = fake_core_new();
	RzCmdStatus s = rz_core_cmd0_rzshell(core, "cmd_last_with_at string hello \\@ 0xdeadbeef");
	mu_assert_eq(s, RZ_CMD_STATUS_OK, "argument cmd is passed as a single arg");
	fake_core_free(core);
	mu_end;
}

static bool test_arg_cmd_last_opt(void) {
	RzCore *core = fake_core_new();
	RzCmdStatus s = rz_core_cmd0_rzshell(core, "cmd_last_opt \"string 'hello everybody'\" cmd 'string hello'");
	mu_assert_eq(s, RZ_CMD_STATUS_OK, "argument cmd is passed as a single arg");
	s = rz_core_cmd0_rzshell(core, "cmd_last_opt \"string 'hello everybody'\"");
	mu_assert_eq(s, RZ_CMD_STATUS_OK, "argument cmd is passed as a single arg");
	fake_core_free(core);
	mu_end;
}

static bool test_last_cmd_status(void) {
	RzCore *core = fake_core_new();
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_INVALID, "no command ran yet");
	rz_core_cmd0_rzshell(core, "string hello");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_OK, "success should be tracked");
	rz_core_cmd0_rzshell(core, "zzz");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_NONEXISTINGCMD, "unknown command should be tracked");
	rz_core_cmd0_rzshell(core, "string");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_WRONG_ARGS, "wrong arguments should be tracked");
	rz_core_cmd0_rzshell(core, "fail; peek");
	mu_assert_eq(peeked_status, RZ_CMD_STATUS_ERROR, "a statement should see the status of the previous one");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_ERROR, "the line should keep the status of its failing statement");
	rz_core_cmd0_rzshell(core, "quit");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_EXIT, "quitting should be tracked");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "fail; quit"), RZ_CMD_STATUS_EXIT, "the line should still quit");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_ERROR, "quitting should not hide an earlier failure");
	rz_core_cmd0_rzshell(core, "string \"hello");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_INVALID, "parse errors should be tracked");
	fake_core_free(core);
	mu_end;
}

static bool test_cmd_str_status(void) {
	RzCore *core = rz_core_new();
	RzCmdStatus status = RZ_CMD_STATUS_INVALID;
	char *out = rz_core_cmd_str_status(core, "echo hello", &status);
	mu_assert_streq_free(out, "hello\n", "output of a successful command");
	mu_assert_eq(status, RZ_CMD_STATUS_OK, "status of a successful command");
	out = rz_core_cmd_str_status(core, "zzz", &status);
	mu_assert_streq_free(out, "", "a missing command prints nothing");
	mu_assert_eq(status, RZ_CMD_STATUS_NONEXISTINGCMD, "status of a missing command");
	out = rz_core_cmd_str_status(core, "echo partial; zzz", &status);
	mu_assert_streq_free(out, "partial\n", "the output should be kept on failure");
	mu_assert_eq(status, RZ_CMD_STATUS_NONEXISTINGCMD, "status of a failed command line");
	mu_assert_null(rz_core_cmd_str(core, "echo partial; zzz"), "rz_core_cmd_str() should still discard a failed output");
	rz_core_free(core);
	mu_end;
}

static bool test_hist_push(void) {
	RzCore *core = rz_core_new();
	RzLine *line = core->cons->line;
	const char *mark = "i5824";
	const char *cmd = "echo i5824";

	rz_line_hist_add(line, cmd);
	int history_top = line->history.top;
	rz_cons_readflush(core->cons);

	free(core->cmdqueue);
	core->cmdqueue = rz_str_newf("< \\x12%s\\n", mark);
	mu_assert_notnull(core->cmdqueue, "cmdqueue should be allocated");

	mu_assert_eq(rz_core_prompt_exec(core), 0, "push_escaped prompt command should execute");
	mu_assert_eq(line->history.top, history_top, "push_escaped should not be added to history");
	mu_assert_streq(rz_line_hist_get(line, history_top), cmd, "last history entry should remain the preexisting matching command");

	const char *res = rz_line_readline(line);
	mu_assert_notnull(res, "reverse-search result should not be null");
	mu_assert_streq(res, cmd, "reverse-search should resolve to prior history, not the injector command");

	rz_cons_readflush(core->cons);
	rz_core_free(core);
	mu_end;
}

static bool test_hist_push_seq(void) {
	RzCore *core = rz_core_new();
	RzLine *line = core->cons->line;
	const char *mark = "i5824s";
	const char *cmd = "echo i5824s";

	rz_line_hist_add(line, cmd);
	int history_top = line->history.top;
	rz_cons_readflush(core->cons);

	free(core->cmdqueue);
	core->cmdqueue = rz_str_newf("echo %s; < \\x12%s\\n", mark, mark);
	mu_assert_notnull(core->cmdqueue, "cmdqueue should be allocated");

	mu_assert_eq(rz_core_prompt_exec(core), 0, "push_escaped prompt command should execute");
	mu_assert_eq(line->history.top, history_top, "command lines containing push_escaped should not be added to history");
	mu_assert_streq(rz_line_hist_get(line, history_top), cmd, "last history entry should remain the preexisting matching command");

	const char *res = rz_line_readline(line);
	mu_assert_notnull(res, "reverse-search result should not be null");
	mu_assert_streq(res, cmd, "reverse-search should resolve to prior history, not the injector command");

	rz_cons_readflush(core->cons);
	rz_core_free(core);
	mu_end;
}

static bool test_hist_push_load(void) {
	int retval = MU_PASSED;
	const char *cmd = "echo i5824l";
	const char *data = "< \\x12i5824l\\n\necho i5824l\n";
	char *old = rz_sys_getenv(RZ_SYS_HOME);
	char *home = rz_file_temp("rz5824");
	char *hist = NULL;
	char *dir = NULL;
	char *cache = NULL;
	RzCore *core = NULL;

	if (!home) {
		mu_cleanup_fail(beach, "home path should be available");
	}
	if (!rz_sys_mkdirp(home)) {
		mu_cleanup_fail(beach, "home dir should be created");
	}
	rz_sys_setenv(RZ_SYS_HOME, home);
	hist = rz_path_home_history();
	if (!hist) {
		mu_cleanup_fail(beach, "history path should be available");
	}
	dir = rz_file_dirname(hist);
	if (!dir) {
		mu_cleanup_fail(beach, "history dir should be available");
	}
	cache = rz_file_dirname(dir);
	if (!cache) {
		mu_cleanup_fail(beach, "cache dir should be available");
	}
	if (!rz_sys_mkdirp(dir)) {
		mu_cleanup_fail(beach, "history dir should be created");
	}
	if (!rz_file_dump(hist, (const ut8 *)data, (int)strlen(data), false)) {
		mu_cleanup_fail(beach, "history file should be written");
	}
	core = rz_core_new();
	if (!core) {
		mu_cleanup_fail(beach, "core should be created");
	}
	mu_assert_streq(rz_line_hist_get(core->cons->line, 1), cmd, "loaded history should keep only normal commands");
	mu_assert_null(rz_line_hist_get(core->cons->line, 2), "loaded push_escaped entry should be removed");

beach:
	rz_core_free(core);
	rz_sys_setenv(RZ_SYS_HOME, old);
	if (hist) {
		rz_file_rm(hist);
	}
	if (dir) {
		rz_file_rm(dir);
	}
	if (cache) {
		rz_file_rm(cache);
	}
	if (home) {
		rz_file_rm(home);
	}
	free(old);
	free(cache);
	free(dir);
	free(hist);
	free(home);
	mu_cleanup_end;
}

static bool test_class_vtable_lookup(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_true(rz_core_file_open_load(core, "malloc://8", 0, RZ_PERM_RW, true), "file");
	rz_config_set(core->config, "asm.arch", "mips");
	rz_config_set_i(core->config, "asm.bits", 32);
	rz_core_cmd0(core, "ac C; acv C 0 0 8; wx 0102030400000000");

	// The printer and the analysis target can differ when embedding Rizin.
	rz_analysis_set_big_endian(core->analysis, true);
	core->print->big_endian = false;
	RzCmdStatus status;
	char *out = rz_core_cmd_str_status(core, "acvfj 0 C", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_OK, "first slot");
	mu_assert_streq_free(out, "[{\"class\":\"C\",\"vtable\":\"0\",\"addr\":16909060}]\n",
		"use the target byte order");

	core->num->value = 8;
	core->num->fvalue = 4.5;
	out = rz_core_cmd_str_status(core, "acvfj 0x10000000000000000+[2+2] C", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_ERROR, "oversized offset after a bracket read");
	mu_assert_streq_free(out, "", "no slot on error");
	mu_assert_eq(core->num->value, 8, "preserve the last integer result");
	mu_assert_true(core->num->fvalue == 4.5, "preserve the last floating-point result");
	rz_core_free(core);
	mu_end;
}

static bool test_disasm_until_ret_json(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_true(rz_core_file_open_load(core, "malloc://64", 0, RZ_PERM_RW, true), "file");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_core_cmd0(core, "wx 90c3");
	RzStrBuf buf;
	rz_strbuf_init(&buf);
	mu_assert_true(rz_core_disasm_until_ret(core, 0, 8, RZ_OUTPUT_MODE_JSON, true, &buf), "capture JSON");
	mu_assert_streq(rz_strbuf_get(&buf), "[{\"offset\":0,\"size\":1,\"opcode\":\"nop\",\"type\":\"nop\"},{\"offset\":1,\"size\":1,\"opcode\":\"ret\",\"type\":\"ret\"}]", "path to return");
	rz_cons_push(core->cons);
	mu_assert_true(rz_core_disasm_until_ret(core, 0, 8, RZ_OUTPUT_MODE_JSON, false, NULL), "print JSON");
	char *printed = rz_str_newf("%s\n", rz_strbuf_get(&buf));
	mu_assert_streq(rz_cons_get_buffer(core->cons), printed, "console and capture agree");
	free(printed);
	rz_cons_pop(core->cons);
	rz_strbuf_set(&buf, "");
	mu_assert_true(rz_core_disasm_until_ret(core, 0, 8, RZ_OUTPUT_MODE_QUIET, true, &buf), "capture text");
	mu_assert_streq(rz_strbuf_get(&buf), "nop\nret", "quiet capture is unchanged");
	rz_strbuf_set(&buf, "prefix");
	mu_assert_true(rz_core_disasm_until_ret(core, 0, 0, RZ_OUTPUT_MODE_JSON, true, &buf), "empty path");
	mu_assert_streq(rz_strbuf_get(&buf), "prefix[]", "append instead of replacing the buffer");
	mu_assert_false(rz_core_disasm_until_ret(core, 0, -1, RZ_OUTPUT_MODE_JSON, true, &buf), "negative limit");
	mu_assert_false(rz_core_disasm_until_ret(core, 0, 1, RZ_OUTPUT_MODE_JSON, true, NULL), "missing output buffer");
	mu_assert_false(rz_core_disasm_until_ret(core, UT64_MAX, 1, RZ_OUTPUT_MODE_JSON, true, &buf), "failed decode");
	mu_assert_streq(rz_strbuf_get(&buf), "prefix[]", "failed requests append no JSON");
	rz_strbuf_fini(&buf);
	rz_core_free(core);
	mu_end;
}

static bool test_class_disassembly_json(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_true(rz_core_file_open_load(core, "malloc://64", 0, RZ_PERM_RW, true), "file");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	RzCmdStatus status;
	char *out = rz_core_cmd_str_status(core, "pdkj", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_ERROR, "no class");
	mu_assert_streq_free(out, "", "no output on error");

	RzBinSymbol *first = rz_bin_object_add_method(obj, "A", "first", 8, 8);
	RzBinSymbol *last = rz_bin_object_add_method(obj, "A", "last", 11, 11);
	RzBinSymbol *other = rz_bin_object_add_method(obj, "B", "other", 20, 20);
	mu_assert_notnull(first, "first method");
	mu_assert_notnull(last, "last method");
	mu_assert_notnull(other, "other class");
	first->size = last->size = other->size = 1;
	rz_core_cmd0(core, "wx 909090c3 @ 8");
	rz_core_seek(core, 20, true);
	rz_core_block_size(core, 2);
	char *expected = rz_core_cmd_str(core, "pDj 4 @ 8");
	mu_assert_notnull(expected, "reference disassembly");
	mu_assert_true(rz_str_startswith(expected, "[{"), "non-empty instruction array");
	out = rz_core_cmd_str_status(core, "pdkj", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_OK, "disassemble class");
	mu_assert_streq_free(out, expected, "first class, including the gap between methods");
	free(expected);
	mu_assert_eq(core->offset, 20, "preserve seek");
	mu_assert_eq(core->blocksize, 2, "preserve block size");

	last->vaddr = UT64_MAX - 1;
	last->size = 4;
	out = rz_core_cmd_str_status(core, "pdkj", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_ERROR, "wrapped method end");
	mu_assert_streq_free(out, "", "no partial JSON");
	last->vaddr = (ut64)INT_MAX + first->vaddr;
	out = rz_core_cmd_str_status(core, "pdkj", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_ERROR, "range too large for the disassembler");
	mu_assert_streq_free(out, "", "no truncated disassembly");
	first->vaddr = last->vaddr = UT64_MAX;
	out = rz_core_cmd_str_status(core, "pdkj", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_ERROR, "no concrete method addresses");
	mu_assert_streq_free(out, "", "no instructions from a different class");
	rz_core_free(core);
	mu_end;
}

static bool test_type_command_colors(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	const char *setup =
		"td \"struct Point { int x; const char *name; };\"; "
		"td \"union Value { int i; char c; };\"; "
		"td \"enum Mode { READ = 1, WRITE = 2 };\"; "
		"td \"typedef struct Point PointAlias;\"; "
		"td \"int process(const struct Point *p);\"";
	mu_assert_eq(rz_core_cmd0_rzshell(core, setup), RZ_CMD_STATUS_OK, "define test types");
	mu_assert_true(rz_analysis_cc_set(core->analysis, "rax example_cc(rdi, rsi)"), "calling convention");
	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "example", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function for type references");
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzType *type = rz_type_parse_string_single(typedb->parser, "struct Point", NULL);
	mu_assert_notnull(type, "variable type");
	RzAnalysisVarStorage storage;
	rz_analysis_var_storage_init_stack(&storage, -0x10);
	RzAnalysisVar *var = rz_analysis_function_set_var(fcn, &storage, type, 0, "point");
	rz_type_free(type);
	mu_assert_notnull(var, "variable for type references");
	const struct {
		const char *cmd;
		bool colored;
	} cases[] = {
		{ "tc", true },
		{ "tc Point", true },
		{ "tcd", true },
		{ "tcd Point", true },
		{ "tsc", true },
		{ "tsc Point", true },
		{ "tsd", true },
		{ "tsd Point", true },
		{ "tuc", true },
		{ "tuc Value", true },
		{ "tud", true },
		{ "tud Value", true },
		{ "tec", true },
		{ "tec Mode", true },
		{ "ted", true },
		{ "ted Mode", true },
		{ "ttc", true },
		{ "ttc PointAlias", true },
		{ "tt PointAlias", true },
		{ "tf", true },
		{ "tf process", true },
		{ "tsl", true },
		{ "tul", true },
		{ "tcc example_cc", true },
		{ "tccl", true },
		{ "tx", true },
		{ "txf 0x100", true },
		{ "txl", false },
		{ "txg", false },
		{ "t", false },
		{ "ts", false },
		{ "tu", false },
		{ "te", false },
		{ "tt", true },
		{ "tcc", false },
		{ "tccj", false },
		{ "tj", false },
		{ "tsj", false },
		{ "tuj", false },
		{ "tej", false },
		{ "ttj", false },
		{ "tfj", false },
		{ "t Point", false },
		{ "ts Point", false },
		{ "tu Value", false },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		rz_config_set_i(core->config, "scr.color", COLOR_MODE_DISABLED);
		char *plain = rz_core_cmd_str(core, cases[i].cmd);
		mu_assert_notnull(plain, cases[i].cmd);
		mu_assert_null(strchr(plain, '\x1b'), "plain output has no escapes");
		rz_config_set_i(core->config, "scr.color", COLOR_MODE_16);
		char *colored = rz_core_cmd_str(core, cases[i].cmd);
		mu_assert_notnull(colored, cases[i].cmd);
		mu_assert_eq(strchr(colored, '\x1b') != NULL, cases[i].colored, cases[i].cmd);
		rz_str_ansi_filter(colored, NULL, NULL, -1);
		mu_assert_streq(colored, plain, cases[i].cmd);
		free(plain);
		free(colored);
	}
	rz_core_cmd0(core, "ec func_var_type red");
	char *custom = rz_core_cmd_str(core, "tc Point");
	mu_assert_notnull(custom, "custom palette output");
	mu_assert_notnull(strstr(custom, Color_RED "char" Color_RESET), "active type color");
	free(custom);
	char *source = rz_core_types_as_c(core, "Point", true);
	mu_assert_notnull(source, "C source for editor/API callers");
	mu_assert_null(strchr(source, '\x1b'), "source APIs stay uncolored");
	free(source);
	rz_core_cmd0(core, "t-*");
	char *empty = rz_core_cmd_str(core, "tc");
	mu_assert_streq_free(empty, "", "empty type listing adds no newline");
	rz_core_free(core);
	mu_end;
}

static bool visual_hexdump_shown;

static RzCmdStatus visual_hexdump_handler(RzCore *core, int argc, const char **argv) {
	visual_hexdump_shown = true;
	return RZ_CMD_STATUS_OK;
}

static bool test_visual_function_preview(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	const char *setup =
		"e scr.interactive=true; e scr.color=0; e scr.utf8=false; "
		"e scr.columns=120; e scr.rows=16; e asm.arch=x86; e asm.bits=64; "
		"on malloc://0x2001; wx c3; wx 90 @ 0x2000; "
		"af+ sparse; afb+ 0 0 1; afb+ 0 0x2000 1";
	mu_assert_eq(rz_core_cmd0_rzshell(core, setup), RZ_CMD_STATUS_OK, "sparse function");
	rz_analysis_set_gp(core->analysis, 0x12345678);
	RzCmdDesc *hexdump = rz_cmd_get_desc(core->rcmd, "pxa");
	mu_assert_notnull(hexdump, "hexdump command");
	hexdump->d.argv_data.cb = visual_hexdump_handler;
	visual_hexdump_shown = false;
	mu_assert_true(rz_cons_readpush(core->cons, "Ppqq", 4), "preview keys");
	int length;
	ut8 *output = rz_core_cmd_raw(core, "Vv", &length);
	mu_assert_notnull(output, "visual output");
	mu_assert_notnull(rz_mem_mem(output, length, (const ut8 *)"0x00002000", 10), "preview includes the distant block");
	mu_assert_true(visual_hexdump_shown, "P wraps to the last representation");
	mu_assert_eq(rz_analysis_get_gp(core->analysis), 0x12345678, "preview preserves the global pointer");
	free(output);
	rz_core_free(core);
	mu_end;
}

static size_t visual_render_count;
static bool visual_resize_preview;

static RzCmdStatus visual_preview_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	visual_render_count++;
	if (visual_resize_preview) {
		rz_config_set_i(core->config, "scr.rows", 20);
		visual_resize_preview = false;
	}
	rz_cons_printf(core->cons, "preview at 0x%" PFMT64x "\n", core->offset);
	return RZ_CMD_STATUS_OK;
}

static bool test_visual_preview_cache(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	const char *setup =
		"e scr.interactive=true; e scr.color=0; e scr.utf8=false; "
		"e scr.columns=120; e scr.rows=16; e asm.arch=x86; e asm.bits=64; "
		"on malloc://16 0x100000000; s 0x100000000; af+ first; "
		"on malloc://16 0x200000000; s 0x200000000; af+ second; s 0x100000000";
	mu_assert_eq(rz_core_cmd0_rzshell(core, setup), RZ_CMD_STATUS_OK, "64-bit functions");
	RzCmdDesc *preview = rz_cmd_desc_get_exec(rz_cmd_get_desc(core->rcmd, "pdr"));
	mu_assert_notnull(preview, "function preview command");
	preview->d.argv_state_data.cb = visual_preview_handler;
	visual_render_count = 0;
	const struct {
		const char *keys;
		size_t renders;
		bool resize;
	} cases[] = {
		{ "\tjjkk\tqq", 1, false },
		{ "qq", 2, false },
		{ "jkqq", 5, false },
		{ "\tk\tqq", 7, true },
		{ ":e asm.bytes=true\n\nqq", 9, false },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		visual_resize_preview = cases[i].resize;
		mu_assert_true(rz_cons_readpush(core->cons, cases[i].keys, strlen(cases[i].keys)), "preview keys");
		char *output = rz_core_cmd_str(core, "Vv");
		mu_assert_notnull(output, "visual output");
		free(output);
		mu_assert_eq(visual_render_count, cases[i].renders, "reuse only the current function preview");
	}
	rz_core_free(core);
	mu_end;
}

static bool test_visual_graph_previews(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_eq(rz_core_cmd0_rzshell(core,
			     "e scr.interactive=true; e scr.color=0; e scr.utf8=false; "
			     "e scr.columns=120; e scr.rows=16; e asm.arch=x86; e asm.bits=64; "
			     "on malloc://512 0x1000; s 0x1000; af+ wide"),
		RZ_CMD_STATUS_OK, "graph setup");
	// A branching graph puts its entry beyond the leftmost preview viewport.
	for (int i = 0; i < 31; i++) {
		ut64 addr = 0x1000 + i * 16;
		ut64 jump = i < 15 ? 0x1000 + (2 * i + 1) * 16 : UT64_MAX;
		ut64 fail = i < 15 ? 0x1000 + (2 * i + 2) * 16 : UT64_MAX;
		rz_core_cmdf(core, "wx c3 @ 0x%" PFMT64x, addr);
		rz_core_cmdf(core, "afb+ 0x1000 0x%" PFMT64x " 1 0x%" PFMT64x " 0x%" PFMT64x,
			addr, jump, fail);
	}
	for (int mode = 0; mode < 6; mode++) {
		if (mode) {
			mu_assert_true(rz_cons_readpush(core->cons, "pqq", 3), "next mode");
			free(rz_core_cmd_str(core, "Vv"));
		}
		mu_assert_true(rz_cons_readpush(core->cons, "qq", 2), "reenter mode");
		int length;
		ut8 *output = rz_core_cmd_raw(core, "Vv", &length);
		mu_assert_notnull(output, "preview output");
		if (mode == 2 || mode == 3) {
			const char *title = "|  0x1000";
			mu_assert_notnull(rz_mem_mem(output, length, (const ut8 *)title, strlen(title)),
				"graph entry is visible in the preview");
		}
		free(output);
	}
	rz_core_free(core);
	mu_end;
}

static bool test_type_and_signature_cmd_status(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	mu_assert_eq(rz_core_cmd0_rzshell(core, "e asm.arch=x86; e asm.bits=64; o malloc://64"),
		RZ_CMD_STATUS_OK, "setup");

	mu_assert_eq(rz_core_cmd0_rzshell(core, "tos /nonexistent_rz_dir_xyz/missing.sdb"),
		RZ_CMD_STATUS_ERROR, "tos returns ERROR on missing sdb");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "td \"\""),
		RZ_CMD_STATUS_ERROR, "td returns ERROR on empty input");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "td \"struct broken {{{ \""),
		RZ_CMD_STATUS_ERROR, "td returns ERROR on invalid C syntax");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "td \"struct rz_test_ok { int a; }\""),
		RZ_CMD_STATUS_OK, "td returns OK on valid C struct");

	mu_assert_eq(rz_core_cmd0_rzshell(core, "af+ test_fn; afb+ 0 0 1"),
		RZ_CMD_STATUS_OK, "create function");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "afs \"not a valid signature (((\" @ 0"),
		RZ_CMD_STATUS_ERROR, "afs returns ERROR on invalid signature");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "afs \"int test_fn(int x)\" @ 0"),
		RZ_CMD_STATUS_OK, "afs returns OK on valid signature");

	rz_core_free(core);
	mu_end;
}

static bool test_il_step_max_and_status(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	mu_assert_eq(rz_core_cmd0_rzshell(core,
			     "e asm.arch=x86; e asm.bits=64; o malloc://64"),
		RZ_CMD_STATUS_OK, "setup");

	// RzIL error status before VM init
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezs"), RZ_CMD_STATUS_ERROR, "aezs fails without VM");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezse"), RZ_CMD_STATUS_ERROR, "aezse fails without VM");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezsu 0x10"), RZ_CMD_STATUS_ERROR, "aezsu fails without VM");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezsue 0x10"), RZ_CMD_STATUS_ERROR, "aezsue fails without VM");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezv rax 1"), RZ_CMD_STATUS_ERROR, "aezv set fails without VM");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezv"), RZ_CMD_STATUS_ERROR, "aezv status fails without VM");

	// RzIL invalid reg and bounded loop via rzil.step.max
	mu_assert_eq(rz_core_cmd0_rzshell(core, "e io.cache=true; wx ebfe @ 0x10; s 0x10; aezi"),
		RZ_CMD_STATUS_OK, "aezi init on eb fe loop");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezv no_such_register 0x42"),
		RZ_CMD_STATUS_ERROR, "aezv fails on unknown register");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezv rax 0x42"),
		RZ_CMD_STATUS_OK, "aezv succeeds on rax");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezs 0"),
		RZ_CMD_STATUS_OK, "aezs 0 is a no-op");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "e rzil.step.max=3; aezsu 0x100"),
		RZ_CMD_STATUS_ERROR, "aezsu stops and fails when exceeding rzil.step.max");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "e rzil.step.max=2; aezsue 0x100"),
		RZ_CMD_STATUS_ERROR, "aezsue stops and fails when exceeding rzil.step.max");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "wx 909090 @ 0x20; s 0x20; aezi; e rzil.step.max=2"),
		RZ_CMD_STATUS_OK, "aezi init on nops");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezsue 0x22"),
		RZ_CMD_STATUS_OK, "aezsue succeeds when reaching target PC at exact rzil.step.max");
	mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "rip"), 0x22,
		"aezsue stops at target PC");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "s 0x20; aezi; e rzil.step.max=1; aezsu 0x22"),
		RZ_CMD_STATUS_ERROR, "aezsu fails when target PC requires more than rzil.step.max steps");
	mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "rip"), 0x21,
		"aezsu executes exactly rzil.step.max steps before stopping");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "s 0x20; aezi; e rzil.step.max=0; aezsu 0x22"),
		RZ_CMD_STATUS_OK, "aezsu succeeds with rzil.step.max=0 (unlimited)");
	mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "rip"), 0x22,
		"aezsu reaches target PC when unlimited");

	rz_core_free(core);
	mu_end;
}

static bool test_project_save_error_status(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	mu_assert_eq(rz_core_cmd0_rzshell(core, "Ps /nonexistent_rz_dir_xyz/bad/project.rzdb"),
		RZ_CMD_STATUS_ERROR, "Ps returns ERROR on failed save");

	rz_core_free(core);
	mu_end;
}

static bool test_bin_prefix_auto_and_ownership(void) {
	char *tmp_path = rz_file_temp("rz-binprefix");
	mu_assert_notnull(tmp_path, "temp path");
	const ut8 payload[] = { 0x90, 0x90, 0x90, 0xc3 };
	mu_assert_true(rz_file_dump(tmp_path, payload, (int)sizeof(payload), false), "dump temp file");

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	// Without a loaded binary, bin.prefix=auto must fail cleanly.
	rz_config_set(core->config, "bin.prefix", "initial");
	mu_assert_streq(core->bin->prefix, "initial", "initial custom prefix");
	mu_assert_null(rz_config_set(core->config, "bin.prefix", "auto"), "auto fails without bin->file");
	mu_assert_streq(core->bin->prefix, "initial", "existing prefix remains valid after failed auto");

	mu_assert_true(rz_core_file_open_load(core, tmp_path, 0, RZ_PERM_R, false), "open temp file");
	mu_assert_notnull(core->bin->file, "bin->file set");
	char *orig_file = rz_str_dup(core->bin->file);
	mu_assert_notnull(orig_file, "dup orig_file");

	mu_assert_notnull(rz_config_set(core->config, "bin.prefix", "auto"), "bin.prefix=auto succeeds");
	mu_assert_streq(core->bin->file, orig_file, "bin->file must not be mutated in place");
	mu_assert_notnull(core->bin->prefix, "bin->prefix populated");
	mu_assert_true(RZ_STR_ISNOTEMPTY(core->bin->prefix), "bin->prefix non-empty");
	mu_assert_null(strchr(core->bin->prefix, '/'), "bin->prefix is basename without path separator");

	mu_assert_notnull(rz_config_set(core->config, "bin.prefix", ""), "clearing bin.prefix succeeds");
	mu_assert_null(core->bin->prefix, "clearing bin.prefix sets NULL");

	free(orig_file);
	rz_core_free(core);
	rz_file_rm(tmp_path);
	free(tmp_path);
	mu_end;
}

static bool test_reopen_core_ooc(void) {
	char *tmp_path = rz_file_temp("rz-ooc");
	mu_assert_notnull(tmp_path, "temp path");
	const ut8 payload[] = { 0x90, 0x90, 0x90, 0xc3 };
	mu_assert_true(rz_file_dump(tmp_path, payload, (int)sizeof(payload), false), "dump temp file");

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_true(rz_core_file_open_load(core, tmp_path, 0, RZ_PERM_R, false), "open temp file");
	mu_assert_notnull(core->io->desc, "io desc");
	mu_assert_streq(core->io->desc->uri, tmp_path, "initial uri");

	// Reopening via ooc calls rz_core_fini(core) before rz_core_file_open(); must not UAF desc->uri.
	rz_core_task_sync_begin(&core->tasks);
	mu_assert_eq(rz_core_cmd0_rzshell(core, "ooc"), RZ_CMD_STATUS_OK, "ooc succeeds without UAF");
	mu_assert_notnull(core->io->desc, "io desc after ooc");
	mu_assert_streq(core->io->desc->uri, tmp_path, "uri preserved after ooc");
	rz_core_task_sync_end(&core->tasks);

	rz_core_free(core);
	rz_file_rm(tmp_path);
	free(tmp_path);
	mu_end;
}

static bool test_serialize_core_config_exclude_load(void) {
	RzCore *src_core = rz_core_new();
	mu_assert_notnull(src_core, "src_core");

	Sdb *db = sdb_new0();
	mu_assert_notnull(db, "db");
	rz_serialize_core_save(db, src_core, NULL);
	rz_core_free(src_core);

	Sdb *cfg_db = sdb_ns(db, "config", false);
	mu_assert_notnull(cfg_db, "config ns");

	// Non-excluded config key must still load normally.
	sdb_set(cfg_db, "asm.bits", "32");

	// Security-sensitive config keys must NOT be applied from serialized project data.
	static const struct {
		const char *key;
		const char *malicious;
	} excluded_cases[] = {
		{ "cmd.prompt", "!id" },
		{ "cmd.open", "!id" },
		{ "cmd.load", "!id" },
		{ "cmd.hit", "!id" },
		{ "cmd.bp", "!id" },
		{ "cmd.onsyscall", "!id" },
		{ "cmd.fcn.new", "!id" },
		{ "cmd.fcn.delete", "!id" },
		{ "cmd.fcn.rename", "!id" },
		{ "cmd.visual", "!id" },
		{ "cmd.vprompt", "!id" },
		{ "cmd.cprompt", "!id" },
		{ "cmd.gprompt", "!id" },
		{ "cmd.stack", "!id" },
		{ "cmd.times", "!id" },
		{ "cmd.esil.step", "!id" },
		{ "cmd.esil.intr", "!id" },
		{ "scr.pager", "/bin/sh" },
		{ "scr.tee", "/tmp/pwned" },
		{ "dbg.profile", "/tmp/evil.rr2" },
		{ "pdb.server", "http://127.0.0.1:9999/symbols" },
		{ "pdb.autoload", "true" },
		{ "bin.libs", "true" },
		{ "bin.dbginfo.debuginfod", "true" },
		{ "bin.dbginfo.debuginfod_urls", "http://127.0.0.1:9999/" },
		{ "bin.dbginfo.dwo_path", "/tmp/evil.dwo" },
		{ "http.bind", "0.0.0.0" },
		{ "http.browser", "/bin/sh" },
		{ "http.cors", "true" },
		{ "http.upload", "true" },
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(excluded_cases); i++) {
		sdb_set(cfg_db, excluded_cases[i].key, excluded_cases[i].malicious);
	}

	RzCore *dst_core = rz_core_new();
	mu_assert_notnull(dst_core, "dst_core");

	char *defaults[RZ_ARRAY_SIZE(excluded_cases)];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(excluded_cases); i++) {
		defaults[i] = rz_config_get_as_string(dst_core->config, excluded_cases[i].key);
		mu_assert_notnull(defaults[i], excluded_cases[i].key);
		mu_assert_true(RZ_STR_NE(defaults[i], excluded_cases[i].malicious), excluded_cases[i].key);
	}

	mu_assert_true(rz_serialize_core_load(db, dst_core, false, NULL, NULL), "rz_serialize_core_load");
	mu_assert_eq(rz_config_get_i(dst_core->config, "asm.bits"), 32, "non-excluded key loaded");

	for (size_t i = 0; i < RZ_ARRAY_SIZE(excluded_cases); i++) {
		char *after = rz_config_get_as_string(dst_core->config, excluded_cases[i].key);
		mu_assert_notnull(after, excluded_cases[i].key);
		mu_assert_streq(after, defaults[i], excluded_cases[i].key);
		free(after);
		free(defaults[i]);
	}

	sdb_free(db);
	rz_core_free(dst_core);
	mu_end;
}

static bool test_rz_color_env(void) {
	char *orig = rz_sys_getenv("RZ_COLOR");

	rz_sys_setenv("RZ_COLOR", NULL);
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core unset RZ_COLOR");
	mu_assert_eq(rz_config_get_i(core->config, "scr.color"), COLOR_MODE_16, "unset RZ_COLOR enables color");
	mu_assert_true((core->print->flags & RZ_PRINT_FLAGS_COLOR) != 0, "unset RZ_COLOR sets print color flag");
	rz_core_free(core);

	rz_sys_setenv("RZ_COLOR", "");
	core = rz_core_new();
	mu_assert_notnull(core, "core empty RZ_COLOR");
	mu_assert_eq(rz_config_get_i(core->config, "scr.color"), COLOR_MODE_16, "empty RZ_COLOR leaves color enabled");
	rz_core_free(core);

	rz_sys_setenv("RZ_COLOR", "0");
	core = rz_core_new();
	mu_assert_notnull(core, "core RZ_COLOR=0");
	mu_assert_eq(rz_config_get_i(core->config, "scr.color"), COLOR_MODE_DISABLED, "RZ_COLOR=0 disables color");
	mu_assert_true((core->print->flags & RZ_PRINT_FLAGS_COLOR) == 0, "RZ_COLOR=0 clears print color flag");
	rz_core_free(core);

	rz_sys_setenv("RZ_COLOR", "2");
	core = rz_core_new();
	mu_assert_notnull(core, "core RZ_COLOR=2");
	mu_assert_eq(rz_config_get_i(core->config, "scr.color"), COLOR_MODE_256, "RZ_COLOR=2 sets 256-color mode");
	rz_core_free(core);

	rz_sys_setenv("RZ_COLOR", "3");
	core = rz_core_new();
	mu_assert_notnull(core, "core RZ_COLOR=3");
	mu_assert_eq(rz_config_get_i(core->config, "scr.color"), COLOR_MODE_16M, "RZ_COLOR=3 sets truecolor mode");
	rz_core_free(core);

	rz_sys_setenv("RZ_COLOR", orig);
	free(orig);
	mu_end;
}

bool test_core_rpc_dispatch_and_framing(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	// 1. ping
	bool should_exit = true;
	char *resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}", &should_exit);
	mu_assert_notnull(resp, "ping resp");
	mu_assert_false(should_exit, "ping does not exit");
	mu_assert_notnull(strstr(resp, "\"pong\":true"), "ping pong");
	mu_assert_notnull(strstr(resp, "\"id\":1"), "ping id 1");
	free(resp);

	// 2. cmd with string params and max_bytes truncation
	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":\"req-2\",\"method\":\"cmd\",\"params\":{\"cmd\":\"echo hello_world_12345\",\"max_bytes\":5}}", &should_exit);
	mu_assert_notnull(resp, "cmd resp");
	mu_assert_notnull(strstr(resp, "\"id\":\"req-2\""), "string id mirrored");
	mu_assert_notnull(strstr(resp, "\"output\":\"hello\""), "truncated to 5 bytes");
	mu_assert_notnull(strstr(resp, "\"truncated\":true"), "truncated flag true");
	free(resp);

	// 3. cmdj with valid JSON output (native embedded data) and non-JSON fallback
	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"cmdj\",\"params\":\"omlj\"}", &should_exit);
	mu_assert_notnull(resp, "cmdj resp");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "cmdj json_valid true");
	mu_assert_notnull(strstr(resp, "\"data\":["), "cmdj embeds native json array");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"cmdj\",\"params\":\"echo not_json\"}", &should_exit);
	mu_assert_notnull(resp, "cmdj fallback resp");
	mu_assert_notnull(strstr(resp, "\"json_valid\":false"), "cmdj fallback json_valid false");
	free(resp);

	// 3b. cmdj rejects trailing garbage, emits json_valid:false on truncation, and compacts multi-line JSON
	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":40,\"method\":\"cmdj\",\"params\":\"echo 123 garbage\"}", &should_exit);
	mu_assert_notnull(resp, "cmdj trailing garbage resp");
	mu_assert_notnull(strstr(resp, "\"json_valid\":false"), "trailing garbage rejected");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":41,\"method\":\"cmdj\",\"params\":{\"cmd\":\"echo [1,2,3,4,5]\",\"max_bytes\":4}}", &should_exit);
	mu_assert_notnull(resp, "cmdj array truncated resp");
	mu_assert_notnull(strstr(resp, "\"truncated\":true"), "cmdj array truncated true");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "cmdj array truncated keeps json_valid true");
	mu_assert_notnull(strstr(resp, "\"data\":[1]"), "cmdj array truncated cleanly on element boundary");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":410,\"method\":\"cmdj\",\"params\":{\"cmd\":\"echo {\\\"k\\\":\\\"12345678\\\"}\",\"max_bytes\":4}}", &should_exit);
	mu_assert_notnull(resp, "cmdj object truncated resp");
	mu_assert_notnull(strstr(resp, "\"truncated\":true"), "cmdj object truncated true");
	mu_assert_notnull(strstr(resp, "\"json_valid\":false"), "cmdj object truncated sets json_valid false");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"cmdj\",\"params\":\"echo '{'; echo '\\\"a\\\":1'; echo '}'\"}", &should_exit);
	mu_assert_notnull(resp, "cmdj multiline resp");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "multiline json valid");
	mu_assert_notnull(strstr(resp, "\"data\":{\"a\":1}"), "multiline json compacted");
	mu_assert_null(strchr(resp, '\n'), "compacted json has no raw newline");
	free(resp);

	// 3c. UTF-8 boundary-safe truncation (2-byte U+00E9 = 0xC3 0xA9 after "ab")
	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":43,\"method\":\"cmd\",\"params\":{\"cmd\":\"echo ab\xc3\xa9z\",\"max_bytes\":3}}", &should_exit);
	mu_assert_notnull(resp, "utf8 trunc resp");
	mu_assert_notnull(strstr(resp, "\"output\":\"ab\""), "utf8 truncated before split multibyte");
	mu_assert_notnull(strstr(resp, "\"truncated\":true"), "utf8 truncated true");
	free(resp);

	// 3d. Unsigned 64-bit id (> ST64_MAX), negative id, invalid non-scalar id, and cmd "q" exit
	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":18446744073709551615,\"method\":\"ping\"}", &should_exit);
	mu_assert_notnull(resp, "ut64 id resp");
	mu_assert_notnull(strstr(resp, "\"id\":18446744073709551615"), "ut64 id preserved");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":-7,\"method\":\"ping\"}", &should_exit);
	mu_assert_notnull(resp, "negative id resp");
	mu_assert_notnull(strstr(resp, "\"id\":-7"), "negative id preserved");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"ping\"}", &should_exit);
	mu_assert_notnull(resp, "object id rejected");
	mu_assert_notnull(strstr(resp, "-32600"), "object id invalid request");
	free(resp);

	should_exit = false;
	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":44,\"method\":\"cmd\",\"params\":\"q\"}", &should_exit);
	mu_assert_notnull(resp, "cmd q resp");
	mu_assert_true(should_exit, "cmd q sets should_exit");
	free(resp);

	// 4. JSON-RPC error codes (-32700, -32600, -32601, -32602) and notification (no id)
	resp = rz_core_rpc_dispatch(core, "{not valid json", NULL);
	mu_assert_notnull(resp, "parse error resp");
	mu_assert_notnull(strstr(resp, "-32700"), "parse error code");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"} trailing", NULL);
	mu_assert_notnull(resp, "trailing request garbage parse error");
	mu_assert_notnull(strstr(resp, "-32700"), "trailing request garbage code");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "[1,2,3]", NULL);
	mu_assert_notnull(resp, "invalid request resp");
	mu_assert_notnull(strstr(resp, "-32600"), "invalid request code");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"unknown_op\"}", NULL);
	mu_assert_notnull(resp, "method not found resp");
	mu_assert_notnull(strstr(resp, "-32601"), "method not found code");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"cmd\",\"params\":123}", NULL);
	mu_assert_notnull(resp, "invalid params resp");
	mu_assert_notnull(strstr(resp, "-32602"), "invalid params code");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}", NULL);
	mu_assert_null(resp, "notification returns NULL");

	// 5. rz_core_rpc_loop with NDJSON, Content-Type-before-Content-Length framing, and quit
	FILE *fin = tmpfile();
	FILE *fout = tmpfile();
	mu_assert_notnull(fin, "tmpfile in");
	mu_assert_notnull(fout, "tmpfile out");
	const char *ndjson_req = "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"ping\"}\n";
	const char *framed_body = "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"quit\"}";
	fputs(ndjson_req, fin);
	fprintf(fin, "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: %zu\r\n\r\n%s",
		strlen(framed_body), framed_body);
	rewind(fin);

	mu_assert_eq(rz_core_rpc_loop(core, fin, fout), 0, "rpc loop returns 0");
	rewind(fout);
	char outbuf[1024] = { 0 };
	size_t nread = fread(outbuf, 1, sizeof(outbuf) - 1, fout);
	mu_assert_true(nread > 0, "rpc loop wrote responses");
	mu_assert_notnull(strstr(outbuf, "\"id\":10"), "NDJSON ping response");
	mu_assert_notnull(strstr(outbuf, "Content-Length:"), "framed response header");
	mu_assert_notnull(strstr(outbuf, "\"id\":11"), "framed quit response");
	fclose(fin);
	fclose(fout);

	// 6. Malformed Content-Length returns non-zero error
	const char *bad_frames[] = {
		"Content-Length: -5\r\n\r\n{}",
		"Content-Length: 0\r\n\r\n",
		"Content-Length: abc\r\n\r\n{}",
		"Content-Type: application/json\r\n\r\n{}",
		"Content-Length: 100\r\n\r\nshort",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad_frames); i++) {
		fin = tmpfile();
		fout = tmpfile();
		mu_assert_notnull(fin, "bad tmpfile in");
		mu_assert_notnull(fout, "bad tmpfile out");
		fputs(bad_frames[i], fin);
		rewind(fin);
		mu_assert_neq(rz_core_rpc_loop(core, fin, fout), 0, bad_frames[i]);
		fclose(fin);
		fclose(fout);
	}

	// 7. batch execution (stop_on_error=false vs true, json=true, invalid params)
	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":70,\"method\":\"batch\",\"params\":{\"cmds\":[\"echo one\",\"zzz_bad_cmd\",\"echo three\"],\"stop_on_error\":true}}",
		&should_exit);
	mu_assert_notnull(resp, "batch stop_on_error resp");
	mu_assert_notnull(strstr(resp, "\"executed\":2"), "batch stopped after 2 cmds");
	mu_assert_notnull(strstr(resp, "\"stopped_on_error\":true"), "batch stopped_on_error true");
	mu_assert_null(strstr(resp, "three"), "third cmd skipped");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":71,\"method\":\"batch\",\"params\":[\"echo alpha\",\"echo beta\"]}",
		&should_exit);
	mu_assert_notnull(resp, "batch array shorthand resp");
	mu_assert_true(rz_json_validate(resp), "batch array shorthand valid json");
	mu_assert_notnull(strstr(resp, "\"executed\":2"), "batch shorthand executed 2");
	mu_assert_notnull(strstr(resp, "\"stopped_on_error\":false"), "batch shorthand no error");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":73,\"method\":\"batch\",\"params\":{\"cmds\":[\"omlj\",\"omlj\"],\"json\":true}}",
		&should_exit);
	mu_assert_notnull(resp, "batch json:true resp");
	mu_assert_true(rz_json_validate(resp), "batch json:true produces strictly valid RFC 8259 JSON");
	mu_assert_notnull(strstr(resp, "\"executed\":2"), "batch json:true executed 2");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":72,\"method\":\"batch\",\"params\":{\"cmds\":[]}}",
		&should_exit);
	mu_assert_notnull(resp, "empty batch rejected");
	mu_assert_notnull(strstr(resp, "-32602"), "empty batch invalid params");
	free(resp);

	// 8. io.write + io.read binary round-trip with embedded NUL bytes (base64: AAEB/w== -> 00 01 01 ff)
	RzCoreFile *fh = rz_core_file_open(core, "malloc://64", RZ_PERM_RW, 0);
	mu_assert_notnull(fh, "malloc://64 opened");
	rz_core_bin_load(core, NULL, 0);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":80,\"method\":\"io.write\",\"params\":{\"addr\":\"0x10\",\"data_b64\":\"AAEB/w==\"}}",
		&should_exit);
	mu_assert_notnull(resp, "io.write resp");
	mu_assert_notnull(strstr(resp, "\"written\":true"), "io.write succeeded");
	mu_assert_notnull(strstr(resp, "\"size\":4"), "io.write wrote 4 bytes");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":81,\"method\":\"io.read\",\"params\":{\"addr\":16,\"size\":4}}",
		&should_exit);
	mu_assert_notnull(resp, "io.read resp");
	mu_assert_notnull(strstr(resp, "\"mapped\":true"), "io.read mapped true");
	mu_assert_notnull(strstr(resp, "\"data_b64\":\"AAEB/w==\""), "io.read preserved NUL bytes");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":82,\"method\":\"io.read\",\"params\":{\"addr\":0,\"size\":0}}",
		&should_exit);
	mu_assert_notnull(resp, "io.read zero size rejected");
	mu_assert_notnull(strstr(resp, "-32602"), "io.read zero size invalid params");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":83,\"method\":\"io.write\",\"params\":{\"addr\":0,\"data_b64\":\"@@@invalid@@@\"}}",
		&should_exit);
	mu_assert_notnull(resp, "io.write bad base64 rejected");
	mu_assert_notnull(strstr(resp, "-32602"), "io.write bad base64 invalid params");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":84,\"method\":\"io.write\",\"params\":{\"addr\":0,\"data_b64\":\"AA=A\"}}",
		&should_exit);
	mu_assert_notnull(resp, "io.write mid-padding base64 rejected");
	mu_assert_notnull(strstr(resp, "-32602"), "io.write mid-padding base64 invalid params");
	free(resp);

	// Content-Length frame containing embedded NUL must be rejected as framing error
	FILE *nul_in = tmpfile();
	FILE *nul_out = tmpfile();
	mu_assert_notnull(nul_in, "nul tmpfile in");
	mu_assert_notnull(nul_out, "nul tmpfile out");
	const char nul_frame[] = "Content-Length: 45\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\"}\0BAD";
	fwrite(nul_frame, 1, sizeof(nul_frame) - 1, nul_in);
	rewind(nul_in);
	mu_assert_eq(rz_core_rpc_loop(core, nul_in, nul_out), 1, "embedded NUL frame rejected");
	fclose(nul_in);
	fclose(nul_out);

	rz_core_free(core);
	mu_end;
}

static bool test_core_rpc_pagination_and_streaming(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://4096", RZ_PERM_RW, 0);
	mu_assert_notnull(cf, "open malloc://4096");
	rz_core_bin_load(core, NULL, UT64_MAX);
	rz_config_set_i(core->config, "scr.color", COLOR_MODE_DISABLED);

	for (int i = 0; i < 60; i++) {
		char name[32];
		snprintf(name, sizeof(name), "rpc_item_%02d", i);
		rz_flag_set(core->flags, name, (ut64)(i * 16), 8);
	}

	bool should_exit = false;

	char *resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":200,\"method\":\"ping\"}", &should_exit);
	mu_assert_notnull(resp, "ping resp");
	mu_assert_notnull(strstr(resp, "\"cmdj.paginate\""), "ping advertises cmdj.paginate");
	mu_assert_notnull(strstr(resp, "\"stream\""), "ping advertises stream");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":201,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"offset\":5,\"limit\":3,\"fields\":[\"name\",\"offset\"]}}",
		&should_exit);
	mu_assert_notnull(resp, "cmdj paginated resp");
	mu_assert_true(rz_json_validate(resp), "paginated cmdj response is valid JSON");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "paginated cmdj json_valid:true");
	mu_assert_notnull(strstr(resp, "\"truncated\":true"), "paginated cmdj truncated:true");
	mu_assert_notnull(strstr(resp, "\"total_bytes\":"), "paginated cmdj includes total_bytes");
	mu_assert_notnull(strstr(resp, "\"returned\":3"), "paginated cmdj returned:3");
	mu_assert_notnull(strstr(resp, "\"has_more\":true"), "paginated cmdj has_more:true");
	mu_assert_notnull(strstr(resp, "\"next_offset\":8"), "paginated cmdj next_offset:8");
	mu_assert_null(strstr(resp, "\"size\":"), "fields projection excludes unrequested size key");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":202,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"max_bytes\":256}}",
		&should_exit);
	mu_assert_notnull(resp, "cmdj max_bytes resp");
	mu_assert_true(rz_json_validate(resp), "max_bytes cmdj response is valid JSON");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "max_bytes cmdj preserves json_valid:true");
	mu_assert_notnull(strstr(resp, "\"truncated\":true"), "max_bytes cmdj sets truncated:true");
	mu_assert_notnull(strstr(resp, "\"has_more\":true"), "max_bytes cmdj sets page.has_more:true");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":203,\"method\":\"cmdj\",\"params\":{\"cmd\":\"ij\",\"fields\":[\"core\"]}}",
		&should_exit);
	mu_assert_notnull(resp, "cmdj object projection resp");
	mu_assert_true(rz_json_validate(resp), "object projection is valid JSON");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "object projection json_valid:true");
	mu_assert_notnull(strstr(resp, "\"core\":{"), "object projection keeps requested core key");
	free(resp);

	FILE *in = tmpfile();
	FILE *out = tmpfile();
	mu_assert_notnull(in, "tmpfile in");
	mu_assert_notnull(out, "tmpfile out");
	const char *req_arr =
		"{\"jsonrpc\":\"2.0\",\"id\":301,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"fields\":[\"name\",\"offset\"],\"stream\":true,\"chunk_bytes\":1024}}\n"
		"{\"jsonrpc\":\"2.0\",\"id\":302,\"method\":\"cmd\",\"params\":{\"cmd\":\"fl\",\"stream\":true,\"chunk_bytes\":1024}}\n"
		"{\"jsonrpc\":\"2.0\",\"id\":303,\"method\":\"quit\"}\n";
	fwrite(req_arr, 1, strlen(req_arr), in);
	rewind(in);

	int loop_rc = rz_core_rpc_loop(core, in, out);
	mu_assert_eq(loop_rc, 0, "rpc_loop streaming exit 0");

	fflush(out);
	long out_sz = ftell(out);
	mu_assert_true(out_sz > 0, "rpc_loop streaming produced output");
	rewind(out);
	char *buf = calloc(1, (size_t)out_sz + 1);
	mu_assert_notnull(buf, "alloc out buf");
	size_t nread = fread(buf, 1, (size_t)out_sz, out);
	buf[nread] = '\0';
	fclose(in);
	fclose(out);

	int arr_chunks = 0;
	int txt_chunks = 0;
	bool saw_301 = false;
	bool saw_302 = false;
	char *line = buf;
	while (line && *line) {
		char *nl = strchr(line, '\n');
		if (nl) {
			*nl = '\0';
		}
		if (*line) {
			mu_assert_true(rz_json_validate(line), "each streamed NDJSON line is valid JSON");
			if (strstr(line, "\"method\":\"rizin.chunk\"") && strstr(line, "\"request_id\":301")) {
				arr_chunks++;
			} else if (strstr(line, "\"method\":\"rizin.chunk\"") && strstr(line, "\"request_id\":302")) {
				txt_chunks++;
			} else if (strstr(line, "\"id\":301")) {
				saw_301 = true;
				mu_assert_notnull(strstr(line, "\"streamed\":true"), "301 final marks streamed:true");
				mu_assert_notnull(strstr(line, "\"json_valid\":true"), "301 final marks json_valid:true");
				mu_assert_notnull(strstr(line, "\"data\":[]"), "301 final keeps data:[]");
			} else if (strstr(line, "\"id\":302")) {
				saw_302 = true;
				mu_assert_notnull(strstr(line, "\"streamed\":true"), "302 final marks streamed:true");
				mu_assert_notnull(strstr(line, "\"output\":\"\""), "302 final keeps output empty");
			}
		}
		line = nl ? nl + 1 : NULL;
	}
	mu_assert_true(arr_chunks >= 2, "cmdj flj streamed into >= 2 chunks at 1024 bytes");
	mu_assert_true(txt_chunks >= 2, "cmd fl streamed into >= 2 chunks at 1024 bytes");
	mu_assert_true(saw_301, "saw final response for 301");
	mu_assert_true(saw_302, "saw final response for 302");
	free(buf);

	// 6. Edge cases: offset >= total, max_bytes < 1 element, duplicate fields dedup, invalid params (-32602)
	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":204,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"offset\":9999,\"limit\":5}}",
		&should_exit);
	mu_assert_notnull(resp, "offset>=total resp");
	mu_assert_true(rz_json_validate(resp), "offset>=total valid json");
	mu_assert_notnull(strstr(resp, "\"returned\":0"), "offset>=total returned 0");
	mu_assert_notnull(strstr(resp, "\"has_more\":false"), "offset>=total has_more false");
	mu_assert_notnull(strstr(resp, "\"data\":[]"), "offset>=total empty array");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":205,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"max_bytes\":8}}",
		&should_exit);
	mu_assert_notnull(resp, "tiny max_bytes resp");
	mu_assert_true(rz_json_validate(resp), "tiny max_bytes valid json");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "tiny max_bytes keeps json_valid true");
	mu_assert_notnull(strstr(resp, "\"returned\":0"), "tiny max_bytes returned 0");
	mu_assert_notnull(strstr(resp, "\"has_more\":true"), "tiny max_bytes has_more true");
	mu_assert_notnull(strstr(resp, "\"data\":[]"), "tiny max_bytes empty array");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":206,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"limit\":1,\"fields\":[\"name\",\"name\"]}}",
		&should_exit);
	mu_assert_notnull(resp, "dup fields resp");
	mu_assert_true(rz_json_validate(resp), "dup fields valid json");
	const char *first_name = strstr(resp, "\"name\":");
	mu_assert_notnull(first_name, "dup fields has name key");
	mu_assert_null(strstr(first_name + 7, "\"name\":"), "dup fields deduplicated");
	free(resp);

	const char *bad_param_reqs[] = {
		"{\"jsonrpc\":\"2.0\",\"id\":210,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"offset\":-1}}",
		"{\"jsonrpc\":\"2.0\",\"id\":211,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"limit\":-5}}",
		"{\"jsonrpc\":\"2.0\",\"id\":212,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"fields\":\"name\"}}",
		"{\"jsonrpc\":\"2.0\",\"id\":213,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"stream\":123}}",
		"{\"jsonrpc\":\"2.0\",\"id\":214,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"chunk_bytes\":0}}",
		"{\"jsonrpc\":\"2.0\",\"id\":215,\"method\":\"cmd\",\"params\":{\"cmd\":\"fl\",\"max_bytes\":-4}}",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad_param_reqs); i++) {
		resp = rz_core_rpc_dispatch(core, bad_param_reqs[i], &should_exit);
		mu_assert_notnull(resp, bad_param_reqs[i]);
		mu_assert_notnull(strstr(resp, "-32602"), bad_param_reqs[i]);
		free(resp);
	}

	// 7. Content-Length framed streaming + empty streamed array (chunks: 0, data: [])
	in = tmpfile();
	out = tmpfile();
	mu_assert_notnull(in, "framed tmpfile in");
	mu_assert_notnull(out, "framed tmpfile out");
	const char *f_req1 = "{\"jsonrpc\":\"2.0\",\"id\":401,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"fields\":[\"name\"],\"stream\":true,\"chunk_bytes\":1024}}";
	const char *f_req2 = "{\"jsonrpc\":\"2.0\",\"id\":402,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"offset\":9999,\"stream\":true}}";
	const char *f_req3 = "{\"jsonrpc\":\"2.0\",\"id\":403,\"method\":\"quit\"}";
	fprintf(in, "Content-Length: %zu\r\n\r\n%s", strlen(f_req1), f_req1);
	fprintf(in, "Content-Length: %zu\r\n\r\n%s", strlen(f_req2), f_req2);
	fprintf(in, "Content-Length: %zu\r\n\r\n%s", strlen(f_req3), f_req3);
	rewind(in);

	mu_assert_eq(rz_core_rpc_loop(core, in, out), 0, "framed streaming loop exit 0");
	fflush(out);
	out_sz = ftell(out);
	mu_assert_true(out_sz > 0, "framed streaming produced output");
	rewind(out);
	buf = calloc(1, (size_t)out_sz + 1);
	mu_assert_notnull(buf, "alloc framed out buf");
	nread = fread(buf, 1, (size_t)out_sz, out);
	buf[nread] = '\0';
	fclose(in);
	fclose(out);
	mu_assert_notnull(strstr(buf, "Content-Length:"), "framed streaming uses Content-Length headers");
	mu_assert_notnull(strstr(buf, "\"method\":\"rizin.chunk\""), "framed streaming emits rizin.chunk");
	mu_assert_notnull(strstr(buf, "\"id\":402"), "empty streamed array final response present");
	mu_assert_notnull(strstr(buf, "\"chunks\":0"), "empty streamed array emits 0 chunks");

	free(buf);

	// limit: 0 must return 0 items (total-count probe) rather than all items
	char *lim0 = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":404,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"limit\":0}}",
		&should_exit);
	mu_assert_notnull(lim0, "limit 0 resp");
	mu_assert_notnull(strstr(lim0, "\"returned\":0"), "limit 0 returned 0");
	mu_assert_notnull(strstr(lim0, "\"has_more\":true"), "limit 0 has_more true");
	mu_assert_notnull(strstr(lim0, "\"data\":[]"), "limit 0 empty data array");
	free(lim0);

	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_visual_function_preview);
	mu_run_test(test_visual_preview_cache);
	mu_run_test(test_visual_graph_previews);
	mu_run_test(test_type_command_colors);
	mu_run_test(test_arg_cmd);
	mu_run_test(test_arg_cmd_last);
	mu_run_test(test_arg_cmd_last_with_at);
	mu_run_test(test_arg_cmd_last_opt);
	mu_run_test(test_last_cmd_status);
	mu_run_test(test_cmd_str_status);
	mu_run_test(test_class_vtable_lookup);
	mu_run_test(test_disasm_until_ret_json);
	mu_run_test(test_class_disassembly_json);
	mu_run_test(test_hist_push);
	mu_run_test(test_hist_push_seq);
	mu_run_test(test_hist_push_load);
	mu_run_test(test_type_and_signature_cmd_status);
	mu_run_test(test_il_step_max_and_status);
	mu_run_test(test_project_save_error_status);
	mu_run_test(test_bin_prefix_auto_and_ownership);
	mu_run_test(test_reopen_core_ooc);
	mu_run_test(test_serialize_core_config_exclude_load);
	mu_run_test(test_rz_color_env);
	mu_run_test(test_core_rpc_dispatch_and_framing);
	mu_run_test(test_core_rpc_pagination_and_streaming);
	return tests_passed != tests_run;
}

mu_main(all_tests)
