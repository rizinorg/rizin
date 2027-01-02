// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_socket.h>
#include "minunit.h"

static char tmp_path[1000];
static const char *runprofile =
	"program=%s\n"
	"arg1=argument1\n"
	"arg2=argument2\n"
	"arg3=argument3\n"
	"setenv=FOO=BAR\n"
	"timeout=3\n"
	"stdout=foo.txt\n";

static const char *runprofile_comments =
	"#!/usr/bin/rz-run\n"
	"# the program to run\n"
	"program=%s\n"
	"\n"
	"  # indented comment\n"
	"arg1=argument1\n";

const char *get_auxiliary_path(const char *s) {
	char *p = rz_sys_pid_to_path(rz_sys_getpid());
	char *pp = (char *)rz_str_lchr(p, RZ_SYS_DIR[0]);
	if (pp) {
		*pp = '\0';
	}
	snprintf(tmp_path, sizeof(tmp_path), "%s%s%s%s%s", p, RZ_SYS_DIR, "auxiliary", RZ_SYS_DIR, s);
	free(p);
	return tmp_path;
}

bool test_rz_run_profile_parse(void) {
	RzRunProfile *rp = rz_run_new(NULL);
	mu_assert_notnull(rp, "create new run profile");

	const char *exe_path = get_auxiliary_path("subprocess-multiargs");
	char *profile = rz_str_newf(runprofile, exe_path);
	bool res = rz_run_parse(rp, profile);
	mu_assert_true(res, "parse run profile");

	rz_run_free(rp);
	mu_end;
}

bool test_rz_run_profile_comments(void) {
	RzRunProfile *rp = rz_run_new(NULL);
	mu_assert_notnull(rp, "create new run profile");

	char *profile = rz_str_newf(runprofile_comments, "/bin/true");
	bool res = rz_run_parse(rp, profile);
	free(profile);
	mu_assert_true(res, "comments and shebang are ignored");
	mu_assert_streq(rp->_program, "/bin/true", "program is parsed after the comments");
	mu_assert_streq(rp->_args[1], "argument1", "arg1 is parsed after the comments");

	rz_run_free(rp);
	mu_end;
}

bool test_rz_run_profile(void) {
	RzRunProfile *rp = rz_run_new(NULL);
	mu_assert_notnull(rp, "create new run profile");

	const char *exe_path = get_auxiliary_path("subprocess-multiargs");
	char *profile = rz_str_newf(runprofile, exe_path);
	bool res = rz_run_parse(rp, profile);
	mu_assert_true(res, "parse run profile");

	int exitcode = rz_run_start(rp);
	mu_assert_eq(exitcode, 0, "run success");

	rz_run_free(rp);
	mu_end;
}

bool test_rz_run_blank_command(void) {
	RzRunProfile *rp = rz_run_new(NULL);
	mu_assert_notnull(rp, "create new run profile");
	// a blank command substitution must fail cleanly
	mu_assert_false(rz_run_parseline(rp, "arg1=!"), "blank ! command");
	mu_assert_false(rz_run_parseline(rp, "arg1=!  "), "blank ! command with spaces");
	mu_assert_false(rz_run_parseline(rp, "arg1=` `"), "blank backtick command");
	mu_assert_false(rz_run_parseline(rp, "arg2=:! "), "blank :! command");
	rz_run_free(rp);
	mu_end;
}

bool test_rz_run_environ_profile(void) {
	char *env[] = {
		"RZ_TEST_NORMAL=hello world",
		"RZ_TEST_PATH=C:\\tools\\bin",
		"RZ_TEST_BSLASH=trailing\\",
		"RZ_TEST_UTF8=/home/Jos\xc3\xa9",
		"RZ_TEST_TAB=a\tb",
		"RZ_TEST_SQUOTE=it's",
		"RZ_TEST_DQUOTE=say \"hi\"",
		"RZ_TEST_BANG=!false",
		"RZ_TEST_DOLLAR=$HOME",
		"RZ_TEST_NL=a\nb\r\nc",
		"RZ_TEST_EMPTY=",
		NULL
	};
	char *profile = rz_run_get_environ_profile(env);
	mu_assert_notnull(profile, "environ profile");
	RzRunProfile *rp = rz_run_new(NULL);
	mu_assert_notnull(rp, "create new run profile");
	mu_assert_true(rz_run_parse(rp, profile), "parse environ profile");
	mu_assert_streq_free(rz_sys_getenv("RZ_TEST_NORMAL"), "hello world", "normal value");
	mu_assert_streq_free(rz_sys_getenv("RZ_TEST_PATH"), "C:\\tools\\bin", "backslashes");
	mu_assert_streq_free(rz_sys_getenv("RZ_TEST_BSLASH"), "trailing\\", "trailing backslash");
	mu_assert_streq_free(rz_sys_getenv("RZ_TEST_UTF8"), "/home/Jos\xc3\xa9", "non-ASCII bytes");
	mu_assert_streq_free(rz_sys_getenv("RZ_TEST_TAB"), "a\tb", "tab");
	mu_assert_streq_free(rz_sys_getenv("RZ_TEST_SQUOTE"), "it's", "single quote");
	mu_assert_streq_free(rz_sys_getenv("RZ_TEST_DQUOTE"), "say \"hi\"", "double quotes");
	mu_assert_streq_free(rz_sys_getenv("RZ_TEST_BANG"), "!false", "no command substitution");
	mu_assert_streq_free(rz_sys_getenv("RZ_TEST_DOLLAR"), "$HOME", "no variable expansion");
	mu_assert_streq_free(rz_sys_getenv("RZ_TEST_NL"), "a\nb\r\nc", "newline and carriage return");
	mu_assert_streq_free(rz_sys_getenv("RZ_TEST_EMPTY"), "", "empty value");
	rz_run_free(rp);
	free(profile);
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_run_environ_profile);
	mu_run_test(test_rz_run_profile_parse);
	mu_run_test(test_rz_run_profile_comments);
	mu_run_test(test_rz_run_profile);
	mu_run_test(test_rz_run_blank_command);
	return tests_passed != tests_run;
}

mu_main(all_tests)
