// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"

#include "minunit.h"
#include "test_sdb.h"

static Sdb *ref_db() {
	Sdb *db = sdb_new0();
	sdb_set(db, "cc.sectarian.ret", "rax");
	sdb_set(db, "cc.sectarian.arg1", "rcx");
	sdb_set(db, "cc.sectarian.arg0", "rdx");
	sdb_set(db, "cc.sectarian.argn", "stack");
	sdb_set(db, "cc.sectarian.maxargs", "2");
	sdb_set(db, "sectarian", "cc");
	return db;
}

static Sdb *ref_db_self_err() {
	Sdb *db = sdb_new0();
	sdb_set(db, "cc.sectarian.ret", "rax");
	sdb_set(db, "cc.sectarian.self", "rsi");
	sdb_set(db, "cc.sectarian.error", "rdi");
	sdb_set(db, "cc.sectarian.arg1", "rcx");
	sdb_set(db, "cc.sectarian.arg0", "rdx");
	sdb_set(db, "cc.sectarian.argn", "stack");
	sdb_set(db, "cc.sectarian.maxargs", "2");
	sdb_set(db, "sectarian", "cc");
	return db;
}

static RzAnalysis *ref_analysis() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_cc_set(analysis, "rax sectarian(rdx, rcx, stack)");
	return analysis;
}

static RzAnalysis *ref_analysis_self_err() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_cc_set(analysis, "rax sectarian(rdx, rcx, stack)");
	rz_analysis_cc_set_self(analysis, "sectarian", "rsi");
	rz_analysis_cc_set_error(analysis, "sectarian", "rdi");
	return analysis;
}

bool test_rz_analysis_cc_set() {
	RzAnalysis *analysis = ref_analysis();
	Sdb *analysis_cc = rz_analysis_get_sdb_cc(analysis);

	Sdb *ref = ref_db();
	assert_sdb_eq(analysis_cc, ref, "set cc");
	sdb_free(ref);

	mu_assert_true(rz_analysis_cc_set(analysis, "rax empty()"), "set empty cc");
	mu_assert_eq(rz_analysis_cc_max_arg(analysis, "empty"), 0, "empty cc has no arguments");
	mu_assert_null(rz_analysis_cc_arg(analysis, "empty", 0), "empty cc has no argument register");
	mu_assert_true(rz_analysis_cc_set(analysis, "rax spaces(   )"), "set whitespace-only cc");
	mu_assert_eq(rz_analysis_cc_max_arg(analysis, "spaces"), 0, "whitespace is not an argument");
	mu_assert_true(rz_analysis_cc_set(analysis, "rax stack_only(stack)"), "set stack-only cc");
	mu_assert_eq(rz_analysis_cc_max_arg(analysis, "stack_only"), 0, "stack is not a register argument");
	mu_assert_streq(rz_analysis_cc_arg(analysis, "stack_only", 0), "stack", "stack fallback");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_cc_set_self_err() {
	RzAnalysis *analysis = ref_analysis_self_err();
	Sdb *analysis_cc = rz_analysis_get_sdb_cc(analysis);

	Sdb *ref = ref_db_self_err();
	assert_sdb_eq(analysis_cc, ref, "set cc");
	sdb_free(ref);

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_cc_get() {
	RzAnalysis *analysis = ref_analysis();
	char *v = rz_analysis_cc_get(analysis, "sectarian");
	mu_assert_streq(v, "rax sectarian (rdx, rcx, stack);", "get cc");
	free(v);
	const char *vv = rz_analysis_cc_self(analysis, "sectarian");
	mu_assert_null(vv, "get self");
	vv = rz_analysis_cc_error(analysis, "sectarian");
	mu_assert_null(vv, "get error");
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_cc_get_self_err() {
	RzAnalysis *analysis = ref_analysis_self_err();
	char *v = rz_analysis_cc_get(analysis, "sectarian");
	mu_assert_streq(v, "rax rsi.sectarian (rdx, rcx, stack) rdi;", "get cc");
	free(v);
	const char *vv = rz_analysis_cc_self(analysis, "sectarian");
	mu_assert_streq(vv, "rsi", "get self");
	vv = rz_analysis_cc_error(analysis, "sectarian");
	mu_assert_streq(vv, "rdi", "get error");
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_cc_del() {
	RzAnalysis *analysis = ref_analysis();
	Sdb *analysis_cc = rz_analysis_get_sdb_cc(analysis);
	rz_analysis_cc_del(analysis, "sectarian");
	Sdb *ref = sdb_new0();
	assert_sdb_eq(analysis_cc, ref, "deleted");
	sdb_free(ref);
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_cc_func_fallback() {
	RzAnalysis *analysis = ref_analysis();
	rz_analysis_set_cc_default(analysis, "sectarian");
	mu_assert_true(rz_analysis_cc_set(analysis, "eax fastcall(ecx, edx, stack)"), "set fastcall");

	const char *sdb_in =
		"known_fn=func\n"
		"func.known_fn.args=2\n"
		"func.known_fn.arg.0=void *,a\n"
		"func.known_fn.arg.1=void *,b\n"
		"func.known_fn.ret=void\n"
		"func.known_fn.cc=fastcall\n"
		"legacy_fn=func\n"
		"func.legacy_fn.args=0\n"
		"func.legacy_fn.ret=void\n"
		"func.legacy_fn.cc=stdapi\n";
	mu_assert_true(rz_type_db_load_callables_sdb_str(analysis->typedb, sdb_in), "load callables");

	mu_assert_streq(rz_analysis_cc_func(analysis, "known_fn"), "fastcall", "valid cc returned");
	mu_assert_streq(rz_analysis_cc_func(analysis, "legacy_fn"), "sectarian", "unknown cc falls back to default");

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "f_test", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create function");
	fcn->cc = rz_str_constpool_get(&analysis->constpool, "sectarian");

	RzCallable *legacy = rz_type_func_get(analysis->typedb, "legacy_fn");
	mu_assert_notnull(legacy, "legacy callable");
	rz_analysis_function_set_type(analysis, fcn, legacy);
	mu_assert_streq(fcn->cc, "sectarian", "unknown callable cc does not overwrite valid function cc");

	RzCallable *known = rz_type_func_get(analysis->typedb, "known_fn");
	mu_assert_notnull(known, "known callable");
	rz_analysis_function_set_type(analysis, fcn, known);
	mu_assert_streq(fcn->cc, "fastcall", "valid callable cc applied to function");

	rz_analysis_free(analysis);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rz_analysis_cc_set);
	mu_run_test(test_rz_analysis_cc_set_self_err);
	mu_run_test(test_rz_analysis_cc_get);
	mu_run_test(test_rz_analysis_cc_get_self_err);
	mu_run_test(test_rz_analysis_cc_del);
	mu_run_test(test_rz_analysis_cc_func_fallback);
	return tests_passed != tests_run;
}

mu_main(all_tests)
