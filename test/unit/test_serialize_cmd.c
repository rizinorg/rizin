// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cmd.h>
#include "test_sdb.h"
#include "minunit.h"

static Sdb *ref_db(void) {
	Sdb *db = sdb_new0();
	Sdb *macros_db = sdb_ns(db, "macros", true);

	sdb_set(macros_db, "macro1","{\"code\":\"pd ${a} @ ${b}\",\"args\":[\"a\",\"b\"]}");

	return db;
}

static RzCmd *ref_cmd(void) {
	RzCmd *cmd = rz_cmd_new(NULL, false);
	const char *macro_args[] = { "a", "b", NULL };

	rz_cmd_macro_add(cmd, "macro1", macro_args, "pd ${a} @ ${b}");

	return cmd;
}

static bool test_cmd_save(void) {
	RzCmd *cmd = ref_cmd();
	Sdb *db = sdb_new0();

	rz_serialize_cmd_save(db, cmd);

	Sdb *expected = ref_db();
	assert_sdb_eq(db, expected, "command macro save");

	sdb_free(db);
	sdb_free(expected);
	rz_cmd_free(cmd);
	mu_end;
}

static bool test_cmd_load(void) {
	Sdb *db = ref_db();
	RzCmd *cmd = rz_cmd_new(NULL, false);

	bool loaded = rz_serialize_cmd_load(db, cmd, NULL);
	sdb_free(db);
	mu_assert_true(loaded, "command macro load");

	const RzCmdMacro *macro = rz_cmd_macro_get(cmd, "macro1");
	mu_assert_notnull(macro, "macro should be restored");
	mu_assert_streq(macro->name, "macro1", "macro name");
	mu_assert_eq(macro->nargs, 2, "macro argument count");
	mu_assert_streq(macro->args[0], "a", "first macro argument");
	mu_assert_streq(macro->args[1], "b", "second macro argument");
	mu_assert_streq(macro->code, "pd ${a} @ ${b}", "macro code");

	rz_cmd_free(cmd);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_cmd_save);
	mu_run_test(test_cmd_load);
	return tests_passed != tests_run;
}

mu_main(all_tests)
