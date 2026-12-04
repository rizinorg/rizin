// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_core.h>
#include <rz_util.h>
#include "minunit.h"
#include "test_config.h"
#include "analysis_private.h"

#include "test_analysis_block_invars.inl"

static void setup_types_db(RzTypeDB *typedb) {
	RzBaseType *b_int_t = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ATOMIC);
	if (!b_int_t) {
		return;
	}
	b_int_t->name = strdup("int");
	b_int_t->size = 32;
	rz_type_db_save_base_type(typedb, b_int_t);
}

static void setup_sdb_for_function(Sdb *res) {
	sdb_set(res, "ExitProcess", "func");
	sdb_num_set(res, "func.ExitProcess.args", 0);
	sdb_set(res, "func.ExitProcess.ret", "void");
	sdb_set(res, "ReadFile", "func");
	sdb_num_set(res, "func.ReadFile.args", 0);
	sdb_set(res, "func.ReadFile.ret", "void");
	sdb_set(res, "memcpy", "func");
	sdb_num_set(res, "func.memcpy.args", 0);
	sdb_set(res, "func.memcpy.ret", "void");
	sdb_set(res, "strchr", "func");
	sdb_num_set(res, "func.strchr.args", 0);
	sdb_set(res, "func.strchr.ret", "void");
	sdb_set(res, "__stack_chk_fail", "func");
	sdb_num_set(res, "func.__stack_chk_fail.args", 0);
	sdb_set(res, "func.__stack_chk_fail.ret", "void");
	sdb_set(res, "WSAStartup", "func");
	sdb_num_set(res, "func.WSAStartup.args", 0);
	sdb_set(res, "func.WSAStartup.ret", "void");
}

bool ht_up_count(void *user, const ut64 k, const void *v) {
	size_t *count = user;
	(*count)++;
	return true;
}

bool ht_sp_count(void *user, const char *k, const void *v) {
	size_t *count = user;
	(*count)++;
	return true;
}

static bool function_check_invariants(RzAnalysis *analysis) {
	if (!block_check_invariants(analysis)) {
		return false;
	}

	RzListIter *it;
	RzAnalysisFunction *fcn;
	rz_list_foreach (analysis->fcns, it, fcn) {
		mu_assert_ptreq(ht_up_find(analysis->ht_addr_fun, fcn->addr, NULL), fcn, "function in addr ht");
		mu_assert_ptreq(ht_sp_find(analysis->ht_name_fun, fcn->name, NULL), fcn, "function in name ht");
	}

	size_t addr_count = 0;
	ht_up_foreach(analysis->ht_addr_fun, ht_up_count, &addr_count);
	mu_assert_eq(addr_count, rz_list_length(analysis->fcns), "function addr ht count");

	size_t name_count = 0;
	ht_sp_foreach(analysis->ht_name_fun, ht_sp_count, &name_count);
	mu_assert_eq(name_count, rz_list_length(analysis->fcns), "function name ht count");

	return true;
}

#define check_invariants function_check_invariants
#define check_leaks      block_check_leaks

#define assert_invariants(analysis) \
	do { \
		if (!check_invariants(analysis)) { \
			return false; \
		} \
	} while (0)
#define assert_leaks(analysis) \
	do { \
		if (!check_leaks(analysis)) { \
			return false; \
		} \
	} while (0)

bool test_rz_analysis_function_relocate() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	assert_invariants(analysis);

	RzAnalysisFunction *fa = rz_analysis_create_function(analysis, "do_something", 0x1337, RZ_ANALYSIS_FCN_TYPE_NULL);
	assert_invariants(analysis);
	RzAnalysisFunction *fb = rz_analysis_create_function(analysis, "do_something_else", 0xdeadbeef, RZ_ANALYSIS_FCN_TYPE_NULL);
	assert_invariants(analysis);
	rz_analysis_create_function(analysis, "do_something_different", 0xc0ffee, RZ_ANALYSIS_FCN_TYPE_NULL);
	assert_invariants(analysis);

	bool success = rz_analysis_function_relocate(fa, fb->addr);
	assert_invariants(analysis);
	mu_assert_false(success, "failed relocate");
	mu_assert_eq(fa->addr, 0x1337, "failed relocate addr");

	success = rz_analysis_function_relocate(fa, 0x1234);
	assert_invariants(analysis);
	mu_assert_true(success, "successful relocate");
	mu_assert_eq(fa->addr, 0x1234, "successful relocate addr");

	assert_leaks(analysis);
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_function_labels() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	RzAnalysisFunction *f = rz_analysis_create_function(analysis, "do_something", 0x1337, RZ_ANALYSIS_FCN_TYPE_NULL);

	bool s = rz_analysis_function_set_label(f, "smartfriend", 0x1339);
	mu_assert_true(s, "set label");
	s = rz_analysis_function_set_label(f, "stray", 0x133c);
	mu_assert_true(s, "set label");
	s = rz_analysis_function_set_label(f, "the", 0x1340);
	mu_assert_true(s, "set label");
	s = rz_analysis_function_set_label(f, "stray", 0x1234);
	mu_assert_false(s, "set label (existing name)");
	s = rz_analysis_function_set_label(f, "henlo", 0x133c);
	mu_assert_false(s, "set label (existing addr)");

	ut64 addr = rz_analysis_function_get_label(f, "smartfriend");
	mu_assert_eq(addr, 0x1339, "get label");
	addr = rz_analysis_function_get_label(f, "stray");
	mu_assert_eq(addr, 0x133c, "get label");
	addr = rz_analysis_function_get_label(f, "skies");
	mu_assert_eq(addr, UT64_MAX, "get label (unknown)");

	const char *name = rz_analysis_function_get_label_at(f, 0x1339);
	mu_assert_streq(name, "smartfriend", "get label at");
	name = rz_analysis_function_get_label_at(f, 0x133c);
	mu_assert_streq(name, "stray", "get label at");
	name = rz_analysis_function_get_label_at(f, 0x1234);
	mu_assert_null(name, "get label at (unknown)");

	rz_analysis_function_delete_label(f, "stray");
	addr = rz_analysis_function_get_label(f, "stray");
	mu_assert_eq(addr, UT64_MAX, "get label (deleted)");
	name = rz_analysis_function_get_label_at(f, 0x133c);
	mu_assert_null(name, "get label at (deleted)");
	addr = rz_analysis_function_get_label(f, "smartfriend");
	mu_assert_eq(addr, 0x1339, "get label (unaffected by delete)");
	name = rz_analysis_function_get_label_at(f, 0x1339);
	mu_assert_streq(name, "smartfriend", "get label at (unaffected by delete)");

	rz_analysis_function_delete_label_at(f, 0x1340);
	addr = rz_analysis_function_get_label(f, "the");
	mu_assert_eq(addr, UT64_MAX, "get label (deleted)");
	name = rz_analysis_function_get_label_at(f, 0x340);
	mu_assert_null(name, "get label at (deleted)");
	addr = rz_analysis_function_get_label(f, "smartfriend");
	mu_assert_eq(addr, 0x1339, "get label (unaffected by delete)");
	name = rz_analysis_function_get_label_at(f, 0x1339);
	mu_assert_streq(name, "smartfriend", "get label at (unaffected by delete)");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_dll_names(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "sub.KERNEL32.dll_ExitProcess");
	mu_assert_notnull(s, "dll_ should be ignored");
	mu_assert_streq(s, "ExitProcess", "dll_ should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.dll_ExitProcess_32");
	mu_assert_notnull(s, "number should be ignored");
	mu_assert_streq(s, "ExitProcess", "number should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sym.imp.KERNEL32.dll_ReadFile");
	mu_assert_notnull(s, "dll_ and number should be ignored case 1");
	mu_assert_streq(s, "ReadFile", "dll_ and number should be ignored case 1");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.VCRUNTIME14.dll_memcpy");
	mu_assert_notnull(s, "dll_ and number should be ignored case 2");
	mu_assert_streq(s, "memcpy", "dll_ and number should be ignored case 2");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.KERNEL32.dll_ExitProcess_32");
	mu_assert_notnull(s, "dll_ and number should be ignored case 3");
	mu_assert_streq(s, "ExitProcess", "dll_ and number should be ignored case 3");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "WS2_32.dll_WSAStartup");
	mu_assert_notnull(s, "dll_ and number should be ignored case 4");
	mu_assert_streq(s, "WSAStartup", "dll_ and number should be ignored case 4");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_ignore_prefixes(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "fcn.KERNEL32.dll_ExitProcess_32");
	mu_assert_null(s, "fcn. names should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "loc.KERNEL32.dll_ExitProcess_32");
	mu_assert_null(s, "loc. names should be ignored");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_remove_rz_prefixes(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "sym.imp.ExitProcess");
	mu_assert_notnull(s, "sym.imp should be ignored");
	mu_assert_streq(s, "ExitProcess", "sym.imp should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sym.imp.fcn.ExitProcess");
	mu_assert_notnull(s, "sym.imp.fcn should be ignored");
	mu_assert_streq(s, "ExitProcess", "sym.imp.fcn should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "longprefix.ExitProcess");
	mu_assert_null(s, "prefixes longer than 3 should not be ignored");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_autonames(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "sub.strchr_123");
	mu_assert_null(s, "function that calls common fcns shouldn't be identified as such");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.__strchr_123");
	mu_assert_null(s, "initial _ should not confuse the api");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.__stack_chk_fail_740");
	mu_assert_null(s, "initial _ should not confuse the api");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sym.imp.strchr");
	mu_assert_notnull(s, "sym.imp. should be ignored");
	mu_assert_streq(s, "strchr", "strchr should be identified");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_initial_underscore(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "sym._strchr");
	mu_assert_notnull(s, "sym._ should be ignored");
	mu_assert_streq(s, "strchr", "strchr should be identified");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_rz_analysis_function_set_type() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 32);
	rz_analysis_cc_set(analysis, "eax sectarian(ecx, edx, stack)");
	rz_type_db_purge(analysis->typedb);
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(analysis->typedb, types_dir, "x86", 32, "linux");

	// Only setup here
	RzAnalysisFunction *f = rz_analysis_create_function(analysis, "postcard", 0x100, RZ_ANALYSIS_FCN_TYPE_NULL);
	RzAnalysisVarStorage stor = { 0 };
	stor.type = RZ_ANALYSIS_VAR_STORAGE_REG;
	stor.reg = "edx";
	rz_analysis_function_set_var(f, &stor, NULL, 4, "oldarg0");
	stor.type = RZ_ANALYSIS_VAR_STORAGE_REG;
	stor.reg = "ecx";
	rz_analysis_function_set_var(f, &stor, NULL, 4, "oldarg1");
	stor.type = RZ_ANALYSIS_VAR_STORAGE_STACK;
	stor.stack_off = 1000;
	rz_analysis_function_set_var(f, &stor, NULL, 4, "oldarg2");
	stor.type = RZ_ANALYSIS_VAR_STORAGE_STACK;
	stor.stack_off = -8;
	rz_analysis_function_set_var(f, &stor, NULL, 4, "oldvar");
	mu_assert_eq(rz_pvector_len(&f->vars), 4, "initial vars");
	// The order in the vars vector is allowed to be different. It is only assumed here because
	// it is currently deterministic and this simplifies the test code.
	RzAnalysisVar *var = rz_pvector_at(&f->vars, 0);
	mu_assert_streq(var->name, "oldarg0", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "var storage type");
	mu_assert_streq(var->storage.reg, "edx", "var storage reg");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	var = rz_pvector_at(&f->vars, 1);
	mu_assert_streq(var->name, "oldarg1", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "var storage type");
	mu_assert_streq(var->storage.reg, "ecx", "var storage reg");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	var = rz_pvector_at(&f->vars, 2);
	mu_assert_streq(var->name, "oldarg2", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, 1000, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	var = rz_pvector_at(&f->vars, 3);
	mu_assert_streq(var->name, "oldvar", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, -8, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	f->is_noreturn = true;

	RzCallable *c = rz_type_callable_new("nopartofme");
	rz_type_callable_arg_add(c, rz_type_callable_arg_new(analysis->typedb, "arg0", rz_type_identifier_of_base_type_str(analysis->typedb, "uint8_t")));
	rz_type_callable_arg_add(c, rz_type_callable_arg_new(analysis->typedb, "arg1", rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t")));
	rz_type_callable_arg_add(c, rz_type_callable_arg_new(analysis->typedb, "arg2", rz_type_identifier_of_base_type_str(analysis->typedb, "int64_t")));
	rz_type_callable_arg_add(c, rz_type_callable_arg_new(analysis->typedb, "arg3", rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t")));
	c->noret = false;
	c->ret = rz_type_identifier_of_base_type_str(analysis->typedb, "uint16_t");
	c->cc = rz_str_constpool_get(&analysis->constpool, "sectarian");

	// Actual testing
	rz_analysis_function_set_type(analysis, f, c);
	rz_type_callable_free(c);
	mu_assert_streq(f->cc, "sectarian", "cc");
	mu_assert_eq(rz_pvector_len(&f->vars), 5, "initial vars");
	// Expected: only the var that was not an arg from before still exists, all
	// args have been replaced by the ones from the callable.
	// See note about the ordering above
	var = rz_pvector_at(&f->vars, 0);
	mu_assert_streq(var->name, "oldvar", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, -8, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	var = rz_pvector_at(&f->vars, 1);
	mu_assert_streq(var->name, "arg0", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "var storage type");
	mu_assert_streq(var->storage.reg, "ecx", "var storage reg");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "uint8_t", "var type");
	var = rz_pvector_at(&f->vars, 2);
	mu_assert_streq(var->name, "arg1", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "var storage type");
	mu_assert_streq(var->storage.reg, "edx", "var storage reg");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "uint32_t", "var type");
	var = rz_pvector_at(&f->vars, 3);
	mu_assert_streq(var->name, "arg2", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, 4, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int64_t", "var type");
	var = rz_pvector_at(&f->vars, 4);
	mu_assert_streq(var->name, "arg3", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, 12, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "uint32_t", "var type");

	mu_assert_notnull(f->ret_type, "ret type");
	mu_assert_eq(f->ret_type->kind, RZ_TYPE_KIND_IDENTIFIER, "ret type kind");
	mu_assert_streq(f->ret_type->identifier.name, "uint16_t", "ret type");

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_rz_analysis_function_set_type_str(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis should be created");
	mu_assert_true(rz_analysis_use(analysis, "x86"), "use x86");
	mu_assert_true(rz_analysis_set_bits(analysis, 32), "set 32 bits");
	rz_analysis_cc_set(analysis, "eax sectarian(ecx, edx, stack)");
	rz_type_db_purge(analysis->typedb);
	rz_type_db_init(analysis->typedb, TEST_BUILD_TYPES_DIR, "x86", 32, "linux");

	RzAnalysisFunction *f = rz_analysis_create_function(analysis, "str_fn", 0x200, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(f, "function should be created");

	mu_assert_true(rz_analysis_function_set_type_str(analysis, f, "uint32_t str_fn(uint8_t a, uint32_t b);"),
		"valid signature sets callable type");
	mu_assert_notnull(f->ret_type, "ret type set");
	mu_assert_eq(rz_pvector_len(&f->vars), 2, "two typed arguments");

	mu_assert_false(rz_analysis_function_set_type_str(analysis, f, "int not_a_callable;"),
		"non-callable declaration rejected cleanly");
	mu_assert_false(rz_analysis_function_set_type_str(analysis, f, "int broken_fn(struct );"),
		"malformed signature rejected cleanly");

	RzAnalysisFunction *dot_fn = rz_analysis_create_function(analysis, "foo.bar", 0x300, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(dot_fn, "dotted function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, dot_fn, "void foo.bar();"),
		"dotted empty-param signature accepted");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, dot_fn, "char foo.bar(int a, ...);"),
		"dotted signature can be updated");
	mu_assert_false(rz_type_func_exist(analysis->typedb, "bar"),
		"dotted function name does not leak truncated callable");

	// Dotted function whose trailing suffix collides with an existing callable in typedb
	rz_type_func_delete(analysis->typedb, "strlen");
	RzCallable *orig_strlen = rz_type_func_new(analysis->typedb, "strlen",
		rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t"));
	mu_assert_notnull(orig_strlen, "orig strlen callable created");
	mu_assert_true(rz_type_callable_arg_add(orig_strlen,
			       rz_type_callable_arg_new(analysis->typedb, "s",
				       rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t"))),
		"orig strlen arg added");
	mu_assert_true(rz_type_func_save(analysis->typedb, orig_strlen), "orig strlen saved in typedb");

	RzAnalysisFunction *sym_strlen = rz_analysis_create_function(analysis, "sym.strlen", 0x400, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(sym_strlen, "sym.strlen function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, sym_strlen, "int sym.strlen(int custom_arg);"),
		"dotted function colliding with existing callable succeeds");
	mu_assert_notnull(sym_strlen->ret_type, "sym.strlen ret type set");
	mu_assert_eq(sym_strlen->ret_type->kind, RZ_TYPE_KIND_IDENTIFIER, "sym.strlen ret type is identifier");
	mu_assert_streq(sym_strlen->ret_type->identifier.name, "int", "sym.strlen ret type is int");
	mu_assert_eq(rz_pvector_len(&sym_strlen->vars), 1, "sym.strlen has one typed argument");
	RzAnalysisVar *custom_var = rz_pvector_at(&sym_strlen->vars, 0);
	mu_assert_notnull(custom_var, "sym.strlen custom_arg var exists");
	mu_assert_streq(custom_var->name, "custom_arg", "sym.strlen arg name applied");
	RzCallable *after_strlen = rz_type_func_get(analysis->typedb, "strlen");
	mu_assert_ptreq(after_strlen, orig_strlen, "existing strlen callable preserved intact");
	mu_assert_eq(rz_pvector_len(after_strlen->args), 1, "existing strlen arg count preserved");
	RzCallableArg *orig_arg = rz_pvector_at(after_strlen->args, 0);
	mu_assert_streq(orig_arg->name, "s", "existing strlen arg name preserved");

	// Failing and non-callable parses on colliding dotted names also preserve the original callable
	mu_assert_false(rz_analysis_function_set_type_str(analysis, sym_strlen, "int sym.strlen(struct );"),
		"malformed colliding dotted signature fails cleanly");
	mu_assert_ptreq(rz_type_func_get(analysis->typedb, "strlen"), orig_strlen,
		"existing strlen callable preserved after parse error");
	mu_assert_false(rz_analysis_function_set_type_str(analysis, sym_strlen, "int (*sym.strlen)(int a);"),
		"non-callable colliding dotted signature fails cleanly");
	mu_assert_ptreq(rz_type_func_get(analysis->typedb, "strlen"), orig_strlen,
		"existing strlen callable preserved after non-callable declaration");

	// Multi-dot name (e.g. sym.imp.printf) colliding with pre-existing callable
	rz_type_func_delete(analysis->typedb, "printf");
	RzCallable *orig_printf = rz_type_func_new(analysis->typedb, "printf",
		rz_type_identifier_of_base_type_str(analysis->typedb, "int32_t"));
	mu_assert_notnull(orig_printf, "orig printf callable created");
	mu_assert_true(rz_type_func_save(analysis->typedb, orig_printf), "orig printf saved in typedb");
	RzAnalysisFunction *imp_printf = rz_analysis_create_function(analysis, "sym.imp.printf", 0x500, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(imp_printf, "sym.imp.printf function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, imp_printf, "int sym.imp.printf(int fmt, int val);"),
		"multi-dot colliding function signature succeeds");
	mu_assert_eq(rz_pvector_len(&imp_printf->vars), 2, "sym.imp.printf has two typed arguments");
	mu_assert_ptreq(rz_type_func_get(analysis->typedb, "printf"), orig_printf,
		"existing printf callable preserved intact");

	// Function with NULL name must not crash
	RzAnalysisFunction *unnamed = rz_analysis_function_new(analysis);
	mu_assert_notnull(unnamed, "unnamed function created");
	mu_assert_null(unnamed->name, "unnamed function has NULL name");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, unnamed, "int anon_sig(int x);"),
		"NULL function name signature succeeds");
	mu_assert_notnull(unnamed->ret_type, "unnamed ret type set");
	mu_assert_eq(rz_pvector_len(&unnamed->vars), 1, "unnamed has one typed argument");
	unnamed->name = rz_str_dup("unnamed_tmp");
	rz_analysis_function_free(unnamed);

	// Duplicate callable key created during signature parse must not leak saved_callable
	rz_type_func_delete(analysis->typedb, "dup_cb");
	RzCallable *orig_dup_cb = rz_type_func_new(analysis->typedb, "dup_cb",
		rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t"));
	mu_assert_notnull(orig_dup_cb, "orig dup_cb callable created");
	mu_assert_true(rz_type_func_save(analysis->typedb, orig_dup_cb), "orig dup_cb saved in typedb");
	RzAnalysisFunction *sym_dup = rz_analysis_create_function(analysis, "sym.dup_cb", 0x600, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(sym_dup, "sym.dup_cb function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, sym_dup, "int other_fn(int (*dup_cb)(int a));"),
		"duplicate callable key during signature parse succeeds without leak");
	RzCallable *after_dup_cb = rz_type_func_get(analysis->typedb, "dup_cb");
	mu_assert_notnull(after_dup_cb, "dup_cb callable exists after parse");
	mu_assert_notnull(after_dup_cb->ret, "dup_cb ret type set");
	mu_assert_streq(after_dup_cb->ret->identifier.name, "int",
		"dup_cb entry came from parsed parameter declarator");

	// Trailing dot (empty suffix) must not detach or delete any callable
	RzAnalysisFunction *trailing_dot = rz_analysis_create_function(analysis, "trailing.", 0x700, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(trailing_dot, "trailing dot function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, trailing_dot, "int trailing_sig(int x);"),
		"trailing dot function signature succeeds");
	mu_assert_notnull(trailing_dot->ret_type, "trailing dot ret type set");

	// Pre-existing NULL-valued entry under dotted suffix is skipped safely
	mu_assert_true(ht_sp_insert(analysis->typedb->callables, "nullval", NULL),
		"insert NULL-valued callable placeholder");
	RzAnalysisFunction *sym_nullval = rz_analysis_create_function(analysis, "sym.nullval", 0x800, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(sym_nullval, "sym.nullval function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, sym_nullval, "int nullval_sig(int x);"),
		"dotted function with NULL-valued suffix entry succeeds");
	ht_sp_delete(analysis->typedb->callables, "nullval");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_noreturn_functions_list() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	rz_analysis_noreturn_add(analysis, NULL, 0x800800);

	RzList *noret = rz_analysis_noreturn_functions(analysis);
	mu_assert_eq(rz_list_length(noret), 1, "Num functions");
	mu_assert_streq(rz_list_first_val(noret), "0x800800", "Addr");
	rz_list_free(noret);

	rz_analysis_noreturn_drop(analysis, "0x800800");
	rz_analysis_noreturn_add(analysis, NULL, 0xdeadbeeff000bad1);

	noret = rz_analysis_noreturn_functions(analysis);
	mu_assert_eq(rz_list_length(noret), 1, "Num functions");
	mu_assert_streq(rz_list_first_val(noret), "0xdeadbeeff000bad1", "Long addr");
	rz_list_free(noret);

	rz_analysis_noreturn_drop(analysis, "0xdeadbeeff000bad1");
	rz_analysis_noreturn_add(analysis, "foobar", UT64_MAX);

	noret = rz_analysis_noreturn_functions(analysis);
	mu_assert_eq(rz_list_length(noret), 1, "Num functions");
	mu_assert_streq(rz_list_first_val(noret), "foobar", "Name");
	rz_list_free(noret);

	rz_analysis_noreturn_drop(analysis, "foobar");

	noret = rz_analysis_noreturn_functions(analysis);
	mu_assert_eq(rz_list_length(noret), 0, "Num functions");
	rz_list_free(noret);

	rz_analysis_free(analysis);
	mu_end;
}

bool test_analysis_function_rename() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	// we know b does not exist, rename a to b
	RzAnalysisFunction *a = rz_analysis_create_function(analysis, "a", 0xcafe, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_true(rz_analysis_function_rename(a, "b"), "rename a to b");
	mu_assert_streq(a->name, "b", "rename a to b failed");

	// we know b does exist, so rename must fail
	RzAnalysisFunction *c = rz_analysis_create_function(analysis, "c", 0xbbbb, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_false(rz_analysis_function_rename(c, "b"), "rename c to b"); // try renaming
	mu_assert_streq(c->name, "c", "c rename succeded"); // whether it actually failed

	rz_analysis_free(analysis);

	mu_end;
}

bool test_analysis_function_force_rename() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	RzAnalysisFunction *a = rz_analysis_create_function(analysis, "a", 0xcafe, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_create_function(analysis, "b", 0xbabe, RZ_ANALYSIS_FCN_TYPE_FCN);

	// rename a to b, but b already exists, so we force rename
	const char *expected_name = "b_cafe";
	const char *new_name = rz_analysis_function_force_rename(a, "b");
	mu_assert_notnull(new_name, "function force rename");
	mu_assert_streq(new_name, expected_name, "incorrect force rename result");
	mu_assert_streq(a->name, expected_name, "incorrenct force rename");

	rz_analysis_free(analysis);

	mu_end;
}

bool test_rz_analysis_function_set_cc() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 32);

	rz_analysis_cc_set(analysis, "eax testcc(ecx, edx, stack)");
	mu_assert_true(rz_analysis_cc_exist(analysis, "testcc"), "testcc should exist");

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "testfunc", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function should be created");

	bool ret = rz_analysis_function_set_cc(analysis, fcn, "testcc");
	mu_assert_true(ret, "setting valid cc should succeed");
	mu_assert_streq(fcn->cc, "testcc", "cc should be set to testcc");

	ret = rz_analysis_function_set_cc(analysis, fcn, "nonexistent");
	mu_assert_false(ret, "setting invalid cc should fail");
	mu_assert_streq(fcn->cc, "testcc", "cc should remain unchanged after failed set");

	ret = rz_analysis_function_set_cc(analysis, fcn, NULL);
	mu_assert_true(ret, "setting NULL cc should succeed");
	mu_assert_null(fcn->cc, "cc should be NULL after clearing");

	ret = rz_analysis_function_set_cc(analysis, fcn, "testcc");
	mu_assert_true(ret, "setting cc back to testcc should succeed");
	ret = rz_analysis_function_set_cc(analysis, fcn, "");
	mu_assert_true(ret, "setting empty string cc should succeed");
	mu_assert_null(fcn->cc, "cc should be NULL after setting empty string");

	ret = rz_analysis_function_set_cc(analysis, fcn, "testcc");
	mu_assert_true(ret, "setting cc to testcc should succeed");
	ret = rz_analysis_function_set_cc(analysis, fcn, "testcc");
	mu_assert_true(ret, "setting same cc again should succeed");
	mu_assert_streq(fcn->cc, "testcc", "cc should still be testcc");

	rz_analysis_cc_set(analysis, "eax anothercc(edx, stack)");
	mu_assert_true(rz_analysis_cc_exist(analysis, "anothercc"), "anothercc should exist");
	ret = rz_analysis_function_set_cc(analysis, fcn, "anothercc");
	mu_assert_true(ret, "setting cc to anothercc should succeed");
	mu_assert_streq(fcn->cc, "anothercc", "cc should be set to anothercc");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_function_get_ret_var() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 32);

	// x86 standard cases
	rz_analysis_cc_set(analysis, "eax test_reg()");
	rz_analysis_cc_set(analysis, "stack+8 test_stack()");
	rz_analysis_cc_set(analysis, "eax,edx,stack+8 test_comp()");

	// ARM64
	rz_analysis_cc_set(analysis, "x0 test_arm64()");

	// fcn Return multiple locations
	rz_analysis_cc_set(analysis, "eax,ebx test_mul_reg()");
	rz_analysis_cc_set(analysis, "stack+8,stack+16 test_mul_stack()");

	// Register pairs
	rz_analysis_cc_set(analysis, "d2,d3 test_tricore()");

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "testfunc", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function should be created");

	bool cc_set1 = rz_analysis_function_set_cc(analysis, fcn, "test_reg");
	mu_assert_true(cc_set1, "failed to set test_reg cc");
	RzAnalysisVar *var_reg_ret = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_reg_ret, "should get ret var for reg cc");
	mu_assert_eq(var_reg_ret->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "storage type should be REG");
	mu_assert_streq(var_reg_ret->storage.reg, "eax", "reg should be eax");
	rz_analysis_var_free(var_reg_ret);

	bool cc_set2 = rz_analysis_function_set_cc(analysis, fcn, "test_stack");
	mu_assert_true(cc_set2, "failed to set test_stack cc");
	RzAnalysisVar *var_stack = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_stack, "should get ret var for stack cc");
	mu_assert_eq(var_stack->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "storage type should be STACK");
	mu_assert_eq(var_stack->storage.stack_off, 8, "stack offset should be 8");
	rz_analysis_var_free(var_stack);

	bool cc_set3 = rz_analysis_function_set_cc(analysis, fcn, "test_comp");
	mu_assert_true(cc_set3, "failed to set test_comp cc");
	RzAnalysisVar *var_comp = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_comp, "should get ret var for composite cc");
	mu_assert_eq(var_comp->storage.type, RZ_ANALYSIS_VAR_STORAGE_COMPOSITE, "storage type should be COMPOSITE");
	mu_assert_eq((int)rz_vector_len(var_comp->storage.composite), 3, "composite should have 3 pieces");

	RzAnalysisVarStoragePiece *p0 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_comp->storage.composite, 0);
	mu_assert_eq(p0->storage->type, RZ_ANALYSIS_VAR_STORAGE_REG, "piece 0 storage should be REG");
	mu_assert_streq(p0->storage->reg, "eax", "piece 0 reg should be eax");

	RzAnalysisVarStoragePiece *p1 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_comp->storage.composite, 1);
	mu_assert_eq(p1->storage->type, RZ_ANALYSIS_VAR_STORAGE_REG, "piece 1 storage should be REG");
	mu_assert_streq(p1->storage->reg, "edx", "piece 1 reg should be edx");

	RzAnalysisVarStoragePiece *p2 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_comp->storage.composite, 2);
	mu_assert_eq(p2->storage->type, RZ_ANALYSIS_VAR_STORAGE_STACK, "piece 2 storage should be STACK");
	mu_assert_eq(p2->storage->stack_off, 8, "piece 2 stack offset should be 8");
	rz_analysis_var_free(var_comp);

	bool cc_set4 = rz_analysis_function_set_cc(analysis, fcn, "test_arm64");
	mu_assert_true(cc_set4, "failed to set test_arm64 cc");
	RzAnalysisVar *var_arm64 = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_arm64, "should get ret var for arm64 cc");
	mu_assert_streq(var_arm64->storage.reg, "x0", "reg should be x0");
	rz_analysis_var_free(var_arm64);

	bool cc_set5 = rz_analysis_function_set_cc(analysis, fcn, "test_mul_reg");
	mu_assert_true(cc_set5, "failed to set test_mul_reg cc");
	RzAnalysisVar *var_mul_reg = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_mul_reg, "should get ret var for mul reg cc");
	mu_assert_eq(var_mul_reg->storage.type, RZ_ANALYSIS_VAR_STORAGE_COMPOSITE, "storage type should be COMPOSITE");
	mu_assert_eq((int)rz_vector_len(var_mul_reg->storage.composite), 2, "reg should have 2 pieces");

	RzAnalysisVarStoragePiece *p_r0 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_mul_reg->storage.composite, 0);
	mu_assert_streq(p_r0->storage->reg, "eax", "piece 0 should be eax");
	mu_assert_eq(p_r0->offset_in_bits, 0, "piece 0 offset should be 0");

	RzAnalysisVarStoragePiece *p_r1 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_mul_reg->storage.composite, 1);
	mu_assert_streq(p_r1->storage->reg, "ebx", "piece 1 should be ebx");
	mu_assert_eq(p_r1->offset_in_bits, 32, "piece 1 offset should be 32"); // Assuming 32-bit fallback
	rz_analysis_var_free(var_mul_reg);

	bool cc_set6 = rz_analysis_function_set_cc(analysis, fcn, "test_mul_stack");
	mu_assert_true(cc_set6, "failed to set test_mul_stack cc");
	RzAnalysisVar *var_mul_stack = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_mul_stack, "should get ret var for stack cc");
	mu_assert_eq((int)rz_vector_len(var_mul_stack->storage.composite), 2, "stack should have 2 pieces");

	RzAnalysisVarStoragePiece *p_mul_s0 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_mul_stack->storage.composite, 0);
	mu_assert_eq(p_mul_s0->storage->stack_off, 8, "stack piece 0 offset 8");

	RzAnalysisVarStoragePiece *p_mul_s1 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_mul_stack->storage.composite, 1);
	mu_assert_eq(p_mul_s1->storage->stack_off, 16, "stack piece 1 offset 16");
	rz_analysis_var_free(var_mul_stack);

	bool cc_set7 = rz_analysis_function_set_cc(analysis, fcn, "test_tricore");
	mu_assert_true(cc_set7, "failed to set test_tricore cc");
	RzAnalysisVar *var_tricore = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_tricore, "should get ret var for tricore cc");
	mu_assert_eq(var_tricore->storage.type, RZ_ANALYSIS_VAR_STORAGE_COMPOSITE, "storage type should be COMPOSITE");

	RzAnalysisVarStoragePiece *p_tri0 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_tricore->storage.composite, 0);
	mu_assert_streq(p_tri0->storage->reg, "d2", "tricore piece 0 should be d2");

	RzAnalysisVarStoragePiece *p_tri1 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_tricore->storage.composite, 1);
	mu_assert_streq(p_tri1->storage->reg, "d3", "tricore piece 1 should be d3");
	rz_analysis_var_free(var_tricore);

	rz_analysis_function_set_cc(analysis, fcn, NULL);
	RzAnalysisVar *var_null = rz_analysis_function_get_ret_var(fcn);
	mu_assert_null(var_null, "should safely return NULL when CC is not set");

	rz_analysis_free(analysis);
	mu_end;
}

static bool run_delta_jmptbl_case(st32 e0, st32 e1, st32 e2, bool expect_switch) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(cf, "open malloc://0x200");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x200);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	core->analysis->opt.jmptbl = true;

	ut8 img[0x200];
	memset(img, 0x90, sizeof(img));
	// 0x1000: cmp ecx, 2; ja 0x101c
	// 0x1005: lea rax, [rip + 0x34]  -> 0x1040
	// 0x100c: lea rdx, [rax + rcx*4]
	// 0x1010: movsxd rdx, dword [rdx]
	// 0x1013: add rdx, rax
	// 0x1016: jmp rdx
	// 0x101c: ret
	const ut8 code[] = {
		0x83, 0xf9, 0x02,
		0x77, 0x17,
		0x48, 0x8d, 0x05, 0x34, 0x00, 0x00, 0x00,
		0x48, 0x8d, 0x14, 0x88,
		0x48, 0x63, 0x12,
		0x48, 0x01, 0xc2,
		0xff, 0xe2
	};
	memcpy(img, code, sizeof(code));
	img[0x1c] = 0xc3;
	rz_write_at_le32(img, (ut32)e0, 0x40);
	rz_write_at_le32(img, (ut32)e1, 0x44);
	rz_write_at_le32(img, (ut32)e2, 0x48);
	img[0x80] = 0xc3;
	img[0x84] = 0xc3;
	img[0x88] = 0xc3;
	mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)),
		"write synthetic switch");

	RzAnalysisFunction *fcn = rz_analysis_create_function(
		core->analysis, "fcn_delta", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create function");
	rz_analysis_fcn(core->analysis, fcn, 0x1000, sizeof(img), RZ_ANALYSIS_XREF_TYPE_NULL);

	RzAnalysisBlock *dispatch = rz_analysis_get_block_at(core->analysis, 0x1005);
	mu_assert_notnull(dispatch, "dispatch block exists");
	if (expect_switch) {
		mu_assert_notnull(dispatch->switch_op,
			"valid 3-entry delta table creates switch_op");
		mu_assert_eq(rz_list_length(dispatch->switch_op->cases), 3,
			"expected 3 switch cases");
	} else {
		mu_assert_null(dispatch->switch_op, "corrupt entry must reject delta table");
	}

	rz_core_free(core);
	return true;
}

bool test_delta_jmptbl_validates_all_entries(void) {
	mu_assert_true(run_delta_jmptbl_case(0x40, 0x44, 0x48, true), "valid delta table");
	mu_assert_true(run_delta_jmptbl_case(0x40, 0x70000000, 0x48, false),
		"invalid entry 1 rejected");
	mu_assert_true(run_delta_jmptbl_case(0x40, 0x44, 0x70000000, false),
		"invalid entry 2 rejected");
	mu_end;
}

bool test_rz_analysis_rebase() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 64);

	RzAnalysisFunction *f1 = rz_analysis_create_function(analysis, "f1", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f2 = rz_analysis_create_function(analysis, "f2", 0x1100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f1, "create f1");
	mu_assert_notnull(f2, "create f2");

	// Label and function-relative variable access on f1
	mu_assert_true(rz_analysis_function_set_label(f1, "lbl1", 0x1010), "set label");
	RzAnalysisVarStorage stor = { .type = RZ_ANALYSIS_VAR_STORAGE_STACK, .stack_off = -8 };
	RzAnalysisVar *var = rz_analysis_function_set_var(f1, &stor, NULL, 8, "v1");
	mu_assert_notnull(var, "set var");
	rz_analysis_var_set_access(var, "rbp", 0x1008, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, -8);

	// Overlapping basic blocks + switch_op
	RzAnalysisBlock *b1 = rz_analysis_create_block(analysis, 0x1000, 0x20);
	RzAnalysisBlock *b2 = rz_analysis_create_block(analysis, 0x1100, 0x20);
	b1->jump = 0x1100;
	b1->fail = 0x1020;
	b1->switch_op = rz_analysis_switch_op_new(0x1004, 0, 1, 0);
	rz_analysis_switch_op_add_case(b1->switch_op, 0x1008, 0, 0x1100);
	rz_analysis_function_add_block(f1, b1);
	rz_analysis_function_add_block(f2, b2);
	rz_analysis_block_unref(b1);
	rz_analysis_block_unref(b2);

	RzPVector *fcns = rz_pvector_new(NULL);
	rz_pvector_push(fcns, f1);
	rz_pvector_push(fcns, f2);
	RzPVector *bbs = rz_pvector_new(NULL);
	rz_pvector_push(bbs, b1);
	rz_pvector_push(bbs, b2);

	// Zero diff is a no-op
	mu_assert_true(rz_analysis_functions_rebase(analysis, fcns, 0), "zero diff functions rebase");
	mu_assert_true(rz_analysis_blocks_rebase(analysis, bbs, 0), "zero diff blocks rebase");
	mu_assert_eq(f1->addr, 0x1000, "zero diff f1");

	// Rebase by +0x100 (f1 moves onto f2's old address)
	mu_assert_true(rz_analysis_functions_rebase(analysis, fcns, 0x100), "functions rebase");
	mu_assert_true(rz_analysis_blocks_rebase(analysis, bbs, 0x100), "blocks rebase");

	mu_assert_eq(f1->addr, 0x1100, "rebased f1 addr");
	mu_assert_eq(f2->addr, 0x1200, "rebased f2 addr");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1100), f1, "lookup rebased f1");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1200), f2, "lookup rebased f2");
	mu_assert_null(rz_analysis_get_function_at(analysis, 0x1000), "old f1 addr gone");
	mu_assert_eq(rz_analysis_function_get_label(f1, "lbl1"), 0x1110, "rebased label addr");
	mu_assert_streq(rz_analysis_function_get_label_at(f1, 0x1110), "lbl1", "rebased label lookup");

	// Function-relative var access must stay at offset +8 (now inst addr 0x1108)
	RzPVector *used = rz_analysis_function_get_vars_used_at(f1, 0x1108);
	mu_assert_notnull(used, "var access at rebased inst addr");
	mu_assert_eq((int)rz_pvector_len(used), 1, "one var at 0x1108");
	mu_assert_ptreq(rz_pvector_at(used, 0), var, "same var at 0x1108");

	// Blocks and switch_op rebased cleanly
	mu_assert_ptreq(rz_analysis_get_block_at(analysis, 0x1100), b1, "lookup rebased b1");
	mu_assert_ptreq(rz_analysis_get_block_at(analysis, 0x1200), b2, "lookup rebased b2");
	mu_assert_eq(b1->jump, 0x1200, "rebased b1->jump");
	mu_assert_eq(b1->fail, 0x1120, "rebased b1->fail");
	mu_assert_eq(b1->switch_op->addr, 0x1104, "rebased switch_op->addr");
	RzAnalysisCaseOp *cop = rz_list_first_val(b1->switch_op->cases);
	mu_assert_eq(cop->addr, 0x1108, "rebased case addr");
	mu_assert_eq(cop->jump, 0x1200, "rebased case jump");

	rz_pvector_free(bbs);
	rz_pvector_free(fcns);
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_functions_rebase_collision_and_dups() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 64);

	RzAnalysisFunction *f1 = rz_analysis_create_function(analysis, "f1", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f2 = rz_analysis_create_function(analysis, "f2", 0x1100, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f3 = rz_analysis_create_function(analysis, "f3", 0x1200, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f1, "create f1");
	mu_assert_notnull(f2, "create f2");
	mu_assert_notnull(f3, "create f3");
	mu_assert_true(rz_analysis_function_set_label(f1, "lbl1", 0x1010), "set label");

	RzPVector *fcns = rz_pvector_new(NULL);
	rz_pvector_push(fcns, NULL);
	rz_pvector_push(fcns, f1);
	rz_pvector_push(fcns, f1);
	rz_pvector_push(fcns, f2);

	// Rebase by +0x100 collides f2 onto non-rebased f3 at 0x1200
	mu_assert_false(rz_analysis_functions_rebase(analysis, fcns, 0x100), "collision with non-rebased function fails");
	mu_assert_eq(f1->addr, 0x1000, "f1 addr unchanged on collision");
	mu_assert_eq(f2->addr, 0x1100, "f2 addr unchanged on collision");
	mu_assert_eq(f3->addr, 0x1200, "f3 addr unchanged on collision");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1000), f1, "lookup f1 after collision");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1100), f2, "lookup f2 after collision");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1200), f3, "lookup f3 after collision");
	mu_assert_eq(rz_analysis_function_get_label(f1, "lbl1"), 0x1010, "label unchanged on collision");

	// Rebase landing on UT64_MAX fails without mutating functions
	mu_assert_false(rz_analysis_functions_rebase(analysis, fcns, UT64_MAX - 0x1000), "rebase to UT64_MAX fails");
	mu_assert_eq(f1->addr, 0x1000, "f1 addr unchanged after UT64_MAX rejection");

	// Reject a function owned by a different RzAnalysis instance
	RzAnalysis *other = rz_analysis_new(NULL);
	RzAnalysisFunction *foreign = rz_analysis_create_function(other, "foreign", 0x2000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(foreign, "create foreign function");
	RzPVector *bad = rz_pvector_new(NULL);
	rz_pvector_push(bad, foreign);
	mu_assert_false(rz_analysis_functions_rebase(analysis, bad, 0x100), "foreign function rejected");
	mu_assert_eq(foreign->addr, 0x2000, "foreign function unchanged");
	rz_pvector_free(bad);
	rz_analysis_free(other);

	// Non-colliding rebase deduplicates f1 so it shifts once
	mu_assert_true(rz_analysis_functions_rebase(analysis, fcns, 0x300), "deduplicated functions rebase succeeds");
	mu_assert_eq(f1->addr, 0x1300, "f1 shifted once");
	mu_assert_eq(f2->addr, 0x1400, "f2 shifted once");
	mu_assert_eq(f3->addr, 0x1200, "f3 untouched");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1300), f1, "lookup rebased f1");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1400), f2, "lookup rebased f2");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1200), f3, "lookup untouched f3");
	mu_assert_null(rz_analysis_get_function_at(analysis, 0x1000), "old f1 addr gone");
	mu_assert_null(rz_analysis_get_function_at(analysis, 0x1100), "old f2 addr gone");
	mu_assert_eq(rz_analysis_function_get_label(f1, "lbl1"), 0x1310, "rebased label addr");
	mu_assert_streq(rz_analysis_function_get_label_at(f1, 0x1310), "lbl1", "rebased label lookup");

	rz_pvector_free(fcns);
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_core_file_reopen_empty_args() {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core created");
	mu_assert_true(rz_core_file_open_load(core, "malloc://64", 0, RZ_PERM_R, false), "open malloc://64");
	rz_config_set_integer(core->config, "bin.baddr", 0x400000);

	// Empty args string must not clobber bin.baddr to 0
	rz_core_file_reopen(core, "", 0, 2);
	mu_assert_eq(rz_config_get_integer(core->config, "bin.baddr"), 0x400000, "empty args preserves bin.baddr");

	// Explicit "0" sets bin.baddr to 0
	rz_core_file_reopen(core, "0", 0, 2);
	mu_assert_eq(rz_config_get_integer(core->config, "bin.baddr"), 0, "explicit 0 updates bin.baddr");

	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_analysis_function_relocate);
	mu_run_test(test_rz_analysis_function_labels);
	mu_run_test(test_ignore_prefixes);
	mu_run_test(test_remove_rz_prefixes);
	mu_run_test(test_dll_names);
	mu_run_test(test_autonames);
	mu_run_test(test_initial_underscore);
	mu_run_test(test_rz_analysis_function_set_type);
	mu_run_test(test_rz_analysis_function_set_type_str);
	mu_run_test(test_rz_analysis_function_set_cc);
	mu_run_test(test_noreturn_functions_list);
	mu_run_test(test_analysis_function_rename);
	mu_run_test(test_analysis_function_force_rename);
	mu_run_test(test_rz_analysis_function_get_ret_var);
	mu_run_test(test_delta_jmptbl_validates_all_entries);
	mu_run_test(test_rz_analysis_rebase);
	mu_run_test(test_rz_analysis_functions_rebase_collision_and_dups);
	mu_run_test(test_rz_core_file_reopen_empty_args);
	return tests_passed != tests_run;
}

mu_main(all_tests)
