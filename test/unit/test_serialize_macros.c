// SPDX-FileCopyrightText: 2026 The Rizin Project
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "minunit.h"
#include "test_sdb.h"

static const char *noargs[] = { NULL };

static Sdb *macro_ref_sdb(void) {
	Sdb *db = sdb_new0();
	sdb_set(db, "show", "{\"args\":[],\"code\":\"echo hi\"}");
	sdb_set(db, "greeting", "{\"args\":[\"name\"],\"code\":\"echo hello ${name}\"}");
	sdb_set(db, "odd", "{\"args\":[\"a\",\"b-c\"],\"code\":\"pd ${a} @ ${b}; echo " PERTURBATOR_JSON "\"}");
	return db;
}

bool test_macros_serialize_save(void) {
	RzCmd *cmd = rz_cmd_new(NULL, false);
	mu_assert_notnull(cmd, "cmd new");
	const char *one[] = { "name", NULL };
	const char *two[] = { "a", "b-c", NULL };
	char *odd_code = rz_str_newf("pd ${a} @ ${b}; echo %s", PERTURBATOR);

	mu_assert_true(rz_cmd_macro_add(cmd, "show", noargs, "echo hi"), "add show");
	mu_assert_true(rz_cmd_macro_add(cmd, "greeting", one, "echo hello ${name}"), "add greeting");
	mu_assert_true(rz_cmd_macro_add(cmd, "odd", two, odd_code), "add odd");

	Sdb *saved = sdb_new0();
	mu_assert_notnull(saved, "saved sdb");
	rz_serialize_macros_save(saved, cmd);
	Sdb *ref = macro_ref_sdb();
	mu_assert_notnull(ref, "ref sdb");
	assert_sdb_json_eq(saved, ref, "macro sdb");

	sdb_free(ref);
	sdb_free(saved);
	free(odd_code);
	rz_cmd_free(cmd);
	mu_end;
}

bool test_macros_serialize_load_merge(void) {
	RzCmd *cmd = rz_cmd_new(NULL, false);
	mu_assert_notnull(cmd, "cmd new");
	mu_assert_true(rz_cmd_macro_add(cmd, "show", noargs, "echo stale"), "preexisting show");
	mu_assert_true(rz_cmd_macro_add(cmd, "keepme", noargs, "echo keep"), "preexisting keepme");

	Sdb *db = macro_ref_sdb();
	mu_assert_notnull(db, "ref sdb");
	mu_assert_true(rz_serialize_macros_load(db, cmd, NULL), "load macros");

	const RzCmdMacro *show = rz_cmd_macro_get(cmd, "show");
	mu_assert_notnull(show, "show restored");
	mu_assert_eq(show->nargs, 0, "show has no args");
	mu_assert_streq(show->code, "echo hi", "show body replaced the stale one");

	const RzCmdMacro *greeting = rz_cmd_macro_get(cmd, "greeting");
	mu_assert_notnull(greeting, "greeting restored");
	mu_assert_eq(greeting->nargs, 1, "greeting arg count");
	mu_assert_streq(greeting->args[0], "name", "greeting arg");
	mu_assert_streq(greeting->code, "echo hello ${name}", "greeting body");

	const RzCmdMacro *odd = rz_cmd_macro_get(cmd, "odd");
	mu_assert_notnull(odd, "odd restored");
	mu_assert_eq(odd->nargs, 2, "odd arg count");
	mu_assert_streq(odd->args[0], "a", "odd first arg");
	mu_assert_streq(odd->args[1], "b-c", "odd second arg");
	char *odd_code = rz_str_newf("pd ${a} @ ${b}; echo %s", PERTURBATOR);
	mu_assert_streq(odd->code, odd_code, "odd body keeps escaped characters");
	free(odd_code);

	const RzCmdMacro *keepme = rz_cmd_macro_get(cmd, "keepme");
	mu_assert_notnull(keepme, "unrelated macro kept");
	mu_assert_streq(keepme->code, "echo keep", "keepme body unchanged");

	sdb_free(db);
	rz_cmd_free(cmd);
	mu_end;
}

bool test_macros_serialize_load_invalid(void) {
	RzCmd *cmd = rz_cmd_new(NULL, false);
	mu_assert_notnull(cmd, "cmd new");
	RzSerializeResultInfo *res = rz_serialize_result_info_new();
	mu_assert_notnull(res, "result info");

	Sdb *bad = sdb_new0();
	sdb_set(bad, "broken", "not-json");
	mu_assert_false(rz_serialize_macros_load(bad, cmd, res), "invalid json rejected");
	mu_assert_eq(rz_list_length(res), 1, "one error for invalid json");
	mu_assert_null(rz_cmd_macro_get(cmd, "broken"), "invalid entry not installed");
	sdb_free(bad);

	rz_list_purge(res);
	bad = sdb_new0();
	sdb_set(bad, "broken", "{\"args\":[1],\"code\":\"echo\"}");
	mu_assert_false(rz_serialize_macros_load(bad, cmd, res), "non-string arg rejected");
	mu_assert_null(rz_cmd_macro_get(cmd, "broken"), "bad arg entry not installed");
	sdb_free(bad);

	rz_list_purge(res);
	bad = sdb_new0();
	sdb_set(bad, "broken", "{\"args\":[]}");
	mu_assert_false(rz_serialize_macros_load(bad, cmd, res), "missing code rejected");
	sdb_free(bad);

	rz_serialize_result_info_free(res);
	rz_cmd_free(cmd);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_macros_serialize_save);
	mu_run_test(test_macros_serialize_load_merge);
	mu_run_test(test_macros_serialize_load_invalid);
	return tests_passed != tests_run;
}

mu_main(all_tests)
