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

static bool test_com_guid_lookup_and_scan(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core should be created");

	char *name = rz_core_com_guid_lookup(core, "00021401-0000-0000-c000-000000000046");
	mu_assert_streq_free(name, "CLSID_ShellLink", "lowercase lookup");

	name = rz_core_com_guid_lookup(core, "{00021401-0000-0000-C000-000000000046}");
	mu_assert_streq_free(name, "CLSID_ShellLink", "braced uppercase lookup");

	name = rz_core_com_guid_lookup(core, "00000000-0000-0000-c000-000000000046");
	mu_assert_streq_free(name, "IID_IUnknown", "IID_IUnknown lookup");

	mu_assert_null(rz_core_com_guid_lookup(core, "deadbeef-dead-beef-dead-beefdeadbeef"), "unknown guid");
	mu_assert_null(rz_core_com_guid_lookup(core, "not-a-guid"), "malformed guid");
	mu_assert_null(rz_core_com_guid_lookup(core, ""), "empty guid");
	mu_assert_null(rz_core_com_guid_lookup(core, "00021401-0000-0000-c000-000000000046x"), "trailing char");
	mu_assert_null(rz_core_com_guid_lookup(core, "00021401x0000-0000-c000-000000000046"), "bad hyphen");
	mu_assert_null(rz_core_com_guid_lookup(core, "zzzzzzzz-0000-0000-c000-000000000046"), "bad hex");
	rz_core_com_guid_hit_free(NULL);

	RzCoreFile *fh = rz_core_file_open(core, "malloc://64", RZ_PERM_RW, 0);
	mu_assert_notnull(fh, "open malloc buffer");
	rz_core_bin_load(core, NULL, 0);

	// Two copies of CLSID_ShellLink + one IID_IUnknown at offsets 0, 16, 32
	const ut8 raw[64] = {
		// 0x00: CLSID_ShellLink {00021401-0000-0000-c000-000000000046}
		0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
		// 0x10: duplicate CLSID_ShellLink
		0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
		// 0x20: IID_IUnknown {00000000-0000-0000-c000-000000000046}
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
		// 0x30: zero padding (must not match)
		0x00
	};
	mu_assert_true(rz_io_write_at(core->io, 0, raw, sizeof(raw)), "write GUID bytes");

	RzPVector *hits = rz_core_com_guid_scan(core, false);
	mu_assert_notnull(hits, "scan without annotate");
	mu_assert_eq(rz_pvector_len(hits), 3, "3 GUID hits expected");
	mu_assert_null(rz_flag_get(core->flags, "guid.CLSID_ShellLink"), "annotate=false must not set flags");
	rz_pvector_free(hits);

	rz_flag_space_set(core->flags, "symbols");
	hits = rz_core_com_guid_scan(core, true);
	mu_assert_notnull(hits, "scan with annotate");
	mu_assert_eq(rz_pvector_len(hits), 3, "3 GUID hits with annotate");
	const RzSpace *cur_fs = rz_flag_space_cur(core->flags);
	mu_assert_notnull(cur_fs, "flagspace restored");
	mu_assert_streq(cur_fs->name, "symbols", "previous flagspace preserved");
	RzFlagItem *f0 = rz_flag_get(core->flags, "guid.CLSID_ShellLink");
	mu_assert_notnull(f0, "first CLSID_ShellLink flag");
	mu_assert_eq(f0->offset, 0x0, "first flag offset");
	RzFlagItem *f1 = rz_flag_get(core->flags, "guid.CLSID_ShellLink.0x10");
	mu_assert_notnull(f1, "duplicate CLSID_ShellLink suffixed flag");
	mu_assert_eq(f1->offset, 0x10, "duplicate flag offset");
	RzFlagItem *f2 = rz_flag_get(core->flags, "guid.IID_IUnknown");
	mu_assert_notnull(f2, "IID_IUnknown flag");
	mu_assert_eq(f2->offset, 0x20, "IID_IUnknown offset");
	const char *cmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x0);
	mu_assert_streq(cmt, "COM GUID: CLSID_ShellLink ({00021401-0000-0000-c000-000000000046})", "comment set");
	rz_pvector_free(hits);

	// Physical mode (io.va = false) scans raw IO without relying on VA maps
	rz_config_set_b(core->config, "io.va", false);
	hits = rz_core_com_guid_scan(core, false);
	mu_assert_notnull(hits, "scan in physical mode");
	mu_assert_eq(rz_pvector_len(hits), 3, "3 GUID hits in physical mode");
	rz_pvector_free(hits);
	rz_config_set_b(core->config, "io.va", true);

	mu_assert_eq(rz_core_cmd0_rzshell(core, "aag"), RZ_CMD_STATUS_OK, "aag succeeds");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aagq"), RZ_CMD_STATUS_OK, "aagq succeeds");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aagj"), RZ_CMD_STATUS_OK, "aagj succeeds");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aagt"), RZ_CMD_STATUS_OK, "aagt succeeds");

	rz_core_free(core);
	mu_end;
}

static bool test_com_interface_vtables_and_vcalls(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	// 1. Explicit define of IShellLinkW (64-bit) -> IUnknown + IShellLinkWVtbl (21 slots) + IShellLinkW + RzAnalysisClass
	mu_assert_true(rz_core_com_interface_define(core, "IShellLinkW"), "define IShellLinkW");
	mu_assert_false(rz_core_com_interface_define(core, "INonExistentComIface"), "unknown iface returns false");

	RzTypeDB *tdb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *vt = rz_type_db_get_struct(tdb, "IShellLinkWVtbl");
	mu_assert_notnull(vt, "IShellLinkWVtbl defined");
	mu_assert_eq(rz_vector_len(&vt->struct_data.members), 21, "IShellLinkW has 3 IUnknown + 18 methods");
	RzTypeStructMember *m3 = rz_vector_index_ptr(&vt->struct_data.members, 3);
	mu_assert_streq(m3->name, "GetPath", "slot 3 is GetPath");
	mu_assert_eq(m3->offset, 24, "slot 3 offset is 0x18 on 64-bit");
	mu_assert_notnull(rz_type_db_get_struct(tdb, "IShellLinkW"), "IShellLinkW struct defined");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "IShellLinkW"), "IShellLinkW class created");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "IUnknown"), "IUnknown base class created");

	// 2. Define all interfaces via aagc all
	RzPVector *all = rz_core_com_interface_recover(core, "all");
	mu_assert_notnull(all, "recover all COM specs");
	mu_assert_true(rz_pvector_len(all) >= 20, "at least 20 COM interfaces defined");
	rz_pvector_free(all);

	// 3. Scan in-memory binary with IID_IShellLinkW + function calling [rax + 0x18] (GetPath)
	RzCoreFile *fh = rz_core_file_open(core, "malloc://256", RZ_PERM_RWX, 0);
	mu_assert_notnull(fh, "open malloc buffer");
	rz_core_bin_load(core, NULL, 0);
	// x86-64 function at 0x00:
	//   0x00: 48 8d 05 79 00 00 00  lea rax, [rip + 0x79]  (-> 0x80 = IID_IShellLinkW)
	//   0x07: ff 50 18              call qword [rax + 0x18] (slot 3 = GetPath)
	//   0x0a: c3                    ret
	const ut8 code[] = { 0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, 0xff, 0x50, 0x18, 0xc3 };
	// IID_IShellLinkW {000214f9-0000-0000-c000-000000000046} at 0x80
	const ut8 iid_shelllinkw[16] = {
		0xf9, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
	};
	mu_assert_true(rz_io_write_at(core->io, 0x0, code, sizeof(code)), "write x86-64 code");
	mu_assert_true(rz_io_write_at(core->io, 0x80, iid_shelllinkw, sizeof(iid_shelllinkw)), "write IID_IShellLinkW");
	rz_core_analysis_fcn(core, 0x0, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	rz_analysis_xrefs_set(core->analysis, 0x0, 0x80, RZ_ANALYSIS_XREF_TYPE_DATA);

	RzPVector *hits = rz_core_com_interface_recover(core, NULL);
	mu_assert_notnull(hits, "scan & recover COM interfaces");
	mu_assert_eq(rz_pvector_len(hits), 1, "1 COM interface recovered from IID_IShellLinkW");
	RzCoreComIfaceHit *h0 = rz_pvector_at(hits, 0);
	mu_assert_streq(h0->name, "IShellLinkW", "matched IShellLinkW");
	mu_assert_eq(h0->calls_annotated, 1, "annotated 1 COM vcall");
	rz_pvector_free(hits);

	const char *vcmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x7);
	mu_assert_notnull(vcmt, "vcall comment set at 0x7");
	mu_assert_streq(vcmt, "COM vcall: IShellLinkW::GetPath (+0x18)", "resolved IShellLinkW::GetPath");

	mu_assert_eq(rz_core_cmd0_rzshell(core, "aagc"), RZ_CMD_STATUS_OK, "aagc succeeds");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aagcj"), RZ_CMD_STATUS_OK, "aagcj succeeds");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aagc IWbemLocator"), RZ_CMD_STATUS_OK, "aagc IWbemLocator succeeds");
	rz_core_com_iface_hit_free(NULL);

	rz_core_free(core);
	mu_end;
}

static bool test_com_interface_edge_cases(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	// 1. INetFwPolicy2Vtbl: 7 IDispatch + 22 own methods = 29 slots matching Windows netfw.h
	mu_assert_true(rz_core_com_interface_define(core, "INetFwPolicy2"), "define INetFwPolicy2");
	RzTypeDB *tdb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *fw = rz_type_db_get_struct(tdb, "INetFwPolicy2Vtbl");
	mu_assert_notnull(fw, "INetFwPolicy2Vtbl defined");
	mu_assert_eq(rz_vector_len(&fw->struct_data.members), 29, "INetFwPolicy2 has 29 slots");
	RzTypeStructMember *m14 = rz_vector_index_ptr(&fw->struct_data.members, 14);
	RzTypeStructMember *m15 = rz_vector_index_ptr(&fw->struct_data.members, 15);
	RzTypeStructMember *m16 = rz_vector_index_ptr(&fw->struct_data.members, 16);
	RzTypeStructMember *m17 = rz_vector_index_ptr(&fw->struct_data.members, 17);
	RzTypeStructMember *m18 = rz_vector_index_ptr(&fw->struct_data.members, 18);
	RzTypeStructMember *m22 = rz_vector_index_ptr(&fw->struct_data.members, 22);
	RzTypeStructMember *m23 = rz_vector_index_ptr(&fw->struct_data.members, 23);
	RzTypeStructMember *m27 = rz_vector_index_ptr(&fw->struct_data.members, 27);
	RzTypeStructMember *m28 = rz_vector_index_ptr(&fw->struct_data.members, 28);
	mu_assert_streq(m14->name, "get_NotificationsDisabled", "slot 14");
	mu_assert_streq(m15->name, "put_NotificationsDisabled", "slot 15");
	mu_assert_streq(m16->name, "get_UnicastResponsesToMulticastBroadcastDisabled", "slot 16");
	mu_assert_streq(m17->name, "put_UnicastResponsesToMulticastBroadcastDisabled", "slot 17");
	mu_assert_streq(m18->name, "get_Rules", "slot 18");
	mu_assert_eq(m18->offset, 0x90, "slot 18 offset on 64-bit");
	mu_assert_streq(m22->name, "RestoreLocalFirewallDefaults", "slot 22");
	mu_assert_streq(m23->name, "get_DefaultInboundAction", "slot 23");
	mu_assert_streq(m27->name, "get_IsRuleGroupCurrentlyEnabled", "slot 27");
	mu_assert_streq(m28->name, "get_LocalPolicyModifyState", "slot 28");

	// 2. Duplicate IIDs, repeated xrefs in one function, base-reg filtering, io.ff=false, oversized bb
	RzCoreFile *fh = rz_core_file_open(core, "malloc://256", RZ_PERM_RWX, 0);
	mu_assert_notnull(fh, "open malloc buffer");
	rz_core_bin_load(core, NULL, 0);
	rz_config_set_b(core->config, "io.ff", false);

	// 0x00: 48 8d 05 89 00 00 00  lea rax, [rip + 0x89]  (-> 0x90 = 2nd IID copy)
	// 0x07: ff 54 24 18           call qword [rsp + 0x18] (must NOT annotate)
	// 0x0b: ff 55 18              call qword [rbp + 0x18] (must NOT annotate)
	// 0x0e: ff 15 18 00 00 00     call qword [rip + 0x18] (must NOT annotate)
	// 0x14: ff 50 18              call qword [rax + 0x18] (slot 3 = GetPath)
	// 0x17: 48 8d 05 72 00 00 00  lea rax, [rip + 0x72]  (-> 0x90, 2nd xref in same fcn)
	// 0x1e: ff 50 20              call qword [rax + 0x20] (slot 4 = GetIDList)
	// 0x21: c3                    ret
	const ut8 code[] = {
		0x48, 0x8d, 0x05, 0x89, 0x00, 0x00, 0x00,
		0xff, 0x54, 0x24, 0x18,
		0xff, 0x55, 0x18,
		0xff, 0x15, 0x18, 0x00, 0x00, 0x00,
		0xff, 0x50, 0x18,
		0x48, 0x8d, 0x05, 0x72, 0x00, 0x00, 0x00,
		0xff, 0x50, 0x20,
		0xc3
	};
	// IID_IShellLinkW {000214f9-0000-0000-c000-000000000046} at 0x80 (unreferenced) and 0x90 (referenced)
	const ut8 iid_shelllinkw[16] = {
		0xf9, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
	};
	// Unanalyzed xref near end of mapped region (0xf8 -> 0x100 boundary) with io.ff=false
	const ut8 tail_code[] = { 0x90, 0xff, 0x50, 0x28, 0xc3 };
	mu_assert_true(rz_io_write_at(core->io, 0x0, code, sizeof(code)), "write code");
	mu_assert_true(rz_io_write_at(core->io, 0x80, iid_shelllinkw, sizeof(iid_shelllinkw)), "write unref IID");
	mu_assert_true(rz_io_write_at(core->io, 0x90, iid_shelllinkw, sizeof(iid_shelllinkw)), "write ref IID");
	mu_assert_true(rz_io_write_at(core->io, 0xf8, tail_code, sizeof(tail_code)), "write tail code");

	rz_core_analysis_fcn(core, 0x0, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	rz_analysis_xrefs_set(core->analysis, 0x0, 0x90, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_analysis_xrefs_set(core->analysis, 0x17, 0x90, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_analysis_xrefs_set(core->analysis, 0xf8, 0x90, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_analysis_xrefs_set(core->analysis, UT64_MAX, 0x90, RZ_ANALYSIS_XREF_TYPE_DATA);

	RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(core->analysis, 0x0, 0);
	mu_assert_notnull(fcn, "function created");
	RzAnalysisBlock *bb = rz_pvector_at(fcn->bbs, 0);
	mu_assert_notnull(bb, "basic block exists");

	// First pass: normal bb->size so 0xf8 exercises the unanalyzed tail window with io.ff=false
	RzPVector *hits = rz_core_com_interface_recover(core, NULL);
	mu_assert_notnull(hits, "recover hits");
	mu_assert_eq(rz_pvector_len(hits), 1, "1 deduplicated IShellLinkW hit");
	RzCoreComIfaceHit *h0 = rz_pvector_at(hits, 0);
	mu_assert_streq(h0->name, "IShellLinkW", "matched IShellLinkW");
	mu_assert_eq(h0->calls_annotated, 3, "annotated 2 in fcn + 1 in tail window");
	rz_pvector_free(hits);

	// Second pass: oversized bb->size (bit 31 set) is safely clamped without OOB/hang
	const ut64 orig_bb_size = bb->size;
	bb->size = 0x80000000ULL;
	hits = rz_core_com_interface_recover(core, NULL);
	bb->size = orig_bb_size;
	mu_assert_notnull(hits, "recover hits with oversized bb");
	mu_assert_eq(rz_pvector_len(hits), 1, "1 hit with oversized bb");
	rz_pvector_free(hits);

	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x07), "rsp call ignored");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x0b), "rbp call ignored");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x0e), "rip call ignored");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x14),
		"COM vcall: IShellLinkW::GetPath (+0x18)", "first vcall annotated");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x1e),
		"COM vcall: IShellLinkW::GetIDList (+0x20)", "second vcall after repeated xref annotated");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0xf9),
		"COM vcall: IShellLinkW::SetIDList (+0x28)", "tail vcall annotated");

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
	mu_run_test(test_com_guid_lookup_and_scan);
	mu_run_test(test_com_interface_vtables_and_vcalls);
	mu_run_test(test_com_interface_edge_cases);
	return tests_passed != tests_run;
}

mu_main(all_tests)
