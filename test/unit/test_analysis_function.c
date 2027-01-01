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
		mu_assert_eq(rz_pvector_len(dispatch->switch_op->cases), 3,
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

static bool run_indirect_branch_test(const ut8 *img, size_t img_size,
	ut64 exp_jump, ut64 exp_fail, size_t exp_bbs) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(cf, "open malloc://0x200");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x200);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);
	core->analysis->opt.jmptbl = true;
	mu_assert_true(rz_io_write_at(core->io, 0x1000, img, img_size), "write code");

	RzAnalysisFunction *fcn = rz_analysis_create_function(
		core->analysis, "fcn_ind", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create function");
	rz_analysis_fcn(core->analysis, fcn, 0x1000, img_size, RZ_ANALYSIS_XREF_TYPE_NULL);

	RzAnalysisBlock *entry = rz_analysis_get_block_at(core->analysis, 0x1000);
	mu_assert_notnull(entry, "entry block exists");
	mu_assert_eq(entry->jump, exp_jump, "expected jump target");
	mu_assert_eq(entry->fail, exp_fail, "expected fail target");
	mu_assert_eq(rz_pvector_len(fcn->bbs), exp_bbs, "expected basic block count");

	rz_core_free(core);
	return true;
}

bool test_indirect_reg_branch_resolution(void) {
	ut8 img[0x200];

	// Case 1: 2-way CMOV + signed 32-bit delta table load + add + jmp reg
	memset(img, 0x90, sizeof(img));
	const ut8 cmov_delta[] = {
		0x48, 0x8d, 0x05, 0x39, 0x00, 0x00, 0x00, // lea rax, [rip + 0x39] -> 0x1040
		0x85, 0xff, // test edi, edi
		0x48, 0x63, 0x48, 0x00, // movsxd rcx, dword [rax + 0]
		0x48, 0x63, 0x50, 0x04, // movsxd rdx, dword [rax + 4]
		0x48, 0x0f, 0x44, 0xca, // cmove rcx, rdx
		0x48, 0x01, 0xc8, // add rax, rcx
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, cmov_delta, sizeof(cmov_delta));
	rz_write_at_le32(img, 0x40, 0x40); // 0x1040 + 0x40 = 0x1080
	rz_write_at_le32(img, 0x50, 0x44); // 0x1040 + 0x50 = 0x1090
	img[0x80] = 0xc3;
	img[0x90] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, 0x1090, 3),
		"2-way cmov delta branch");

	// Case 2: 2-way 64-bit pointer table load + mov reg, reg + sub + cmov
	memset(img, 0x90, sizeof(img));
	const ut8 ptr64_sub[] = {
		0x48, 0x8d, 0x05, 0x39, 0x00, 0x00, 0x00, // lea rax, [rip + 0x39] -> 0x1040
		0x48, 0x8b, 0x48, 0x00, // mov rcx, qword [rax + 0]
		0x48, 0x8b, 0x50, 0x08, // mov rdx, qword [rax + 8]
		0x48, 0x89, 0xce, // mov rsi, rcx
		0x48, 0x0f, 0x44, 0xf2, // cmove rsi, rdx
		0x48, 0xc7, 0xc7, 0x10, 0x00, 0x00, 0x00, // mov rdi, 0x10
		0x48, 0x29, 0xfe, // sub rsi, rdi
		0xff, 0xe6 // jmp rsi
	};
	memcpy(img, ptr64_sub, sizeof(ptr64_sub));
	rz_write_at_le64(img, 0x1090, 0x40); // 0x1090 - 0x10 = 0x1080
	rz_write_at_le64(img, 0x10a0, 0x48); // 0x10a0 - 0x10 = 0x1090
	img[0x80] = 0xc3;
	img[0x90] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, 0x1090, 3),
		"2-way 64-bit pointer table + sub");

	// Case 3: 1-way 32-bit zero-ext load + movsxd reg, reg + add + stack store
	memset(img, 0x90, sizeof(img));
	const ut8 zext_sxd[] = {
		0x48, 0x8d, 0x05, 0x39, 0x00, 0x00, 0x00, // lea rax, [rip + 0x39] -> 0x1040
		0x8b, 0x48, 0x00, // mov ecx, dword [rax + 0]
		0x48, 0x63, 0xd1, // movsxd rdx, ecx
		0x48, 0x89, 0x54, 0x24, 0x08, // mov qword [rsp + 8], rdx
		0x48, 0x01, 0xd0, // add rax, rdx
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, zext_sxd, sizeof(zext_sxd));
	rz_write_at_le32(img, 0x40, 0x40); // 0x1040 + 0x40 = 0x1080
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, UT64_MAX, 2),
		"1-way mov32 + movsxd reg + store");

	// Case 4: 2-way direct LEA + CMOV + dedup CMOV + jmp reg
	memset(img, 0x90, sizeof(img));
	const ut8 cmov_lea[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [rip + 0x79] -> 0x1080
		0x48, 0x8d, 0x0d, 0x82, 0x00, 0x00, 0x00, // lea rcx, [rip + 0x82] -> 0x1090
		0x85, 0xff, // test edi, edi
		0x48, 0x0f, 0x45, 0xc1, // cmovne rax, rcx
		0x48, 0x0f, 0x44, 0xc1, // cmove rax, rcx (dedup)
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, cmov_lea, sizeof(cmov_lea));
	img[0x80] = 0xc3;
	img[0x90] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, 0x1090, 3),
		"2-way cmov lea with dedup");

	// Case 5: negative tests — out-of-range delta, >2-way CMOV overflow,
	// clobbering ops (call, xor, imul, xchg, partial al write), gs: load, SIB UJMP
	memset(img, 0x90, sizeof(img));
	memcpy(img, cmov_delta, sizeof(cmov_delta));
	rz_write_at_le32(img, 0x40, 0x40);
	rz_write_at_le32(img, 0x70000000, 0x44);
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"out-of-range cmov delta rejected");

	// 3-way CMOV exceeds max 2 values -> cleared
	memset(img, 0x90, sizeof(img));
	const ut8 cmov_three[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [0x1080]
		0x48, 0x8d, 0x0d, 0x82, 0x00, 0x00, 0x00, // lea rcx, [0x1090]
		0x48, 0x8d, 0x15, 0x8b, 0x00, 0x00, 0x00, // lea rdx, [0x10a0]
		0x48, 0x0f, 0x44, 0xc1, // cmove rax, rcx
		0x48, 0x0f, 0x45, 0xc2, // cmovne rax, rdx (>2 -> clear)
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, cmov_three, sizeof(cmov_three));
	img[0x80] = img[0x90] = img[0xa0] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"3-way cmov overflow rejected");

	// Call clobber
	memset(img, 0x90, sizeof(img));
	const ut8 call_clobber[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [0x1080]
		0xe8, 0x84, 0x00, 0x00, 0x00, // call 0x1090
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, call_clobber, sizeof(call_clobber));
	img[0x80] = img[0x90] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"call clobber invalidates tracked jump target");

	// Partial register write (xor al, al) clears rax
	memset(img, 0x90, sizeof(img));
	const ut8 partial_clobber[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [0x1080]
		0x30, 0xc0, // xor al, al
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, partial_clobber, sizeof(partial_clobber));
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"partial register write invalidates rax");

	// Unhandled op (imul) resets tracked state
	memset(img, 0x90, sizeof(img));
	const ut8 imul_clobber[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [0x1080]
		0x48, 0x0f, 0xaf, 0xc1, // imul rax, rcx
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, imul_clobber, sizeof(imul_clobber));
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"imul resets tracked state");

	// Memory-indirect SIB jump (jmp qword [rax + rcx*8]) must not resolve to rax
	memset(img, 0x90, sizeof(img));
	const ut8 sib_ujmp[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [0x1080]
		0xff, 0x24, 0xc8 // jmp qword [rax + rcx*8]
	};
	memcpy(img, sib_ujmp, sizeof(sib_ujmp));
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"memory-indirect SIB ujmp not misresolved to base reg");

	// Segment-prefixed load (mov rax, qword gs:[rax + 0]) rejected
	memset(img, 0x90, sizeof(img));
	const ut8 gs_load[] = {
		0x48, 0x8d, 0x05, 0x39, 0x00, 0x00, 0x00, // lea rax, [0x1040]
		0x65, 0x48, 0x8b, 0x40, 0x00, // mov rax, qword gs:[rax]
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, gs_load, sizeof(gs_load));
	rz_write_at_le64(img, 0x1080, 0x40);
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"segment-prefixed memory load rejected");

	// Tracked rbp store must reset state (not skipped as frame spill)
	memset(img, 0x90, sizeof(img));
	const ut8 tracked_bp_store[] = {
		0x48, 0x8d, 0x2d, 0x39, 0x00, 0x00, 0x00, // lea rbp, [0x1040]
		0x48, 0x89, 0x55, 0x00, // mov qword [rbp + 0], rdx
		0x48, 0x8b, 0x45, 0x00, // mov rax, qword [rbp + 0]
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, tracked_bp_store, sizeof(tracked_bp_store));
	rz_write_at_le64(img, 0x1080, 0x40);
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"tracked rbp store invalidates tracked state");

	// Non-allowlisted reg-dst op (xchg) resets tracked state
	memset(img, 0x90, sizeof(img));
	const ut8 xchg_clobber[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [0x1080]
		0x48, 0x91, // xchg rax, rcx
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, xchg_clobber, sizeof(xchg_clobber));
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"xchg resets tracked state");

	// 32-bit truncation deduplicates colliding low-32-bit values
	memset(img, 0x90, sizeof(img));
	const ut8 trunc32_dedup[] = {
		0x48, 0xb9, 0x80, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // mov rcx, 0x100001080
		0x48, 0xba, 0x80, 0x10, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, // mov rdx, 0x200001080
		0x0f, 0x44, 0xca, // cmove ecx, edx -> 0x1080 (dedup)
		0xff, 0xe1 // jmp rcx
	};
	memcpy(img, trunc32_dedup, sizeof(trunc32_dedup));
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, UT64_MAX, 2),
		"32-bit truncation deduplicates values");

	// Indirect jump to function prelude (push rbp; mov rbp, rsp) rejected as tail call
	memset(img, 0x90, sizeof(img));
	const ut8 jmp_tail[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [rip + 0x79] -> 0x1080
		0x85, 0xff, // test edi, edi
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, jmp_tail, sizeof(jmp_tail));
	img[0x80] = 0x55; // push rbp
	img[0x81] = 0x48;
	img[0x82] = 0x89;
	img[0x83] = 0xe5; // mov rbp, rsp
	img[0x84] = 0xc3; // ret
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"indirect jump to function prelude rejected");

	// Indirect jump to an existing external function is not absorbed into caller
	{
		memset(img, 0x90, sizeof(img));
		memcpy(img, jmp_tail, sizeof(jmp_tail));
		img[0x80] = 0xc3;
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0x1000);
		mu_assert_notnull(cf, "open malloc://0x200");
		rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x200);
		rz_config_set_string(core->config, "asm.arch", "x86");
		rz_config_set_integer(core->config, "asm.bits", 64);
		core->analysis->opt.jmptbl = true;
		mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write code");

		RzAnalysisFunction *callee = rz_analysis_create_function(
			core->analysis, "fcn_callee", 0x1080, RZ_ANALYSIS_FCN_TYPE_FCN);
		mu_assert_notnull(callee, "create callee");
		RzAnalysisFunction *fcn = rz_analysis_create_function(
			core->analysis, "fcn_caller", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
		mu_assert_notnull(fcn, "create caller");
		rz_analysis_fcn(core->analysis, fcn, 0x1000, sizeof(img), RZ_ANALYSIS_XREF_TYPE_NULL);

		RzAnalysisBlock *entry = rz_analysis_get_block_at(core->analysis, 0x1000);
		mu_assert_notnull(entry, "entry block exists");
		mu_assert_eq(entry->jump, UT64_MAX, "external function target not resolved as intra-fcn jump");
		mu_assert_eq(entry->fail, UT64_MAX, "external function target fail unset");
		mu_assert_eq(rz_pvector_len(fcn->bbs), 1, "caller does not absorb external function");
		rz_core_free(core);
	}

	// 32-bit address-size override (0x67) memory load masks upper 32 bits of base reg
	{
		memset(img, 0x90, sizeof(img));
		const ut8 addr32_load[] = {
			0x48, 0xb8, 0x40, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // mov rax, 0x100001040
			0x67, 0x48, 0x8b, 0x00, // mov rax, qword [eax]
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, addr32_load, sizeof(addr32_load));
		rz_write_at_le64(img, 0x1080, 0x40); // low 32-bit addr 0x1040 -> 0x1080
		img[0x80] = 0xc3;
		img[0x90] = 0xc3;

		ut8 hi_img[0x200];
		memset(hi_img, 0, sizeof(hi_img));
		rz_write_at_le64(hi_img, 0x1090, 0x40); // unmasked 64-bit addr 0x100001040 -> 0x1090

		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		RzCoreFile *cf_lo = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0x1000);
		mu_assert_notnull(cf_lo, "open low map");
		rz_io_map_add(core->io, cf_lo->fd, RZ_PERM_RWX, 0, 0x1000, 0x200);
		RzCoreFile *cf_hi = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RW, 0x100001000ULL);
		mu_assert_notnull(cf_hi, "open high map");
		rz_io_map_add(core->io, cf_hi->fd, RZ_PERM_RW, 0, 0x100001000ULL, 0x200);
		rz_config_set_string(core->config, "asm.arch", "x86");
		rz_config_set_integer(core->config, "asm.bits", 64);
		core->analysis->opt.jmptbl = true;
		mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write low image");
		mu_assert_true(rz_io_write_at(core->io, 0x100001000ULL, hi_img, sizeof(hi_img)), "write high image");

		RzAnalysisFunction *fcn = rz_analysis_create_function(
			core->analysis, "fcn_addr32", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
		mu_assert_notnull(fcn, "create addr32 function");
		rz_analysis_fcn(core->analysis, fcn, 0x1000, sizeof(img), RZ_ANALYSIS_XREF_TYPE_NULL);

		RzAnalysisBlock *entry = rz_analysis_get_block_at(core->analysis, 0x1000);
		mu_assert_notnull(entry, "entry block exists");
		mu_assert_eq(entry->jump, 0x1080, "32-bit addr-size load reads masked 0x1040, not 0x100001040");
		mu_assert_eq(entry->fail, UT64_MAX, "addr32 fail unset");
		mu_assert_eq(rz_pvector_len(fcn->bbs), 2, "addr32 resolves only masked target");
		rz_core_free(core);
	}

	// No-ops (endbr64, nop, cmp, test), untracked & cleared rbp stores,
	// ds:/ss: loads, dst-only clobber ops, and invalid/untracked/16-bit operand paths
	// on unrelated registers preserve the tracked jump target in rax
	{
		memset(img, 0x90, sizeof(img));
		const ut8 noops_clobbers_segs[] = {
			0xf3, 0x0f, 0x1e, 0xfa, // endbr64
			0x90, // nop
			0x83, 0xff, 0x00, // cmp edi, 0
			0x85, 0xff, // test edi, edi
			0x48, 0xc7, 0xc0, 0x80, 0x11, 0x00, 0x00, // mov rax, 0x1180
			0x48, 0x89, 0x4d, 0xf8, // mov qword [rbp - 8], rcx (untracked rbp store)
			0x48, 0xc7, 0xc5, 0x80, 0x11, 0x00, 0x00, // mov rbp, 0x1180
			0x48, 0x31, 0xed, // xor rbp, rbp (clear rbp slot -> count == 0)
			0x48, 0x89, 0x4d, 0xf8, // mov qword [rbp - 8], rcx (cleared rbp store)
			0x36, 0x48, 0x8b, 0x40, 0x00, // mov rax, qword ss:[rax + 0] -> 0x1188
			0x3e, 0x48, 0x8b, 0x40, 0x00, // mov rax, qword ds:[rax + 0] -> 0x11c0
			0x48, 0xc7, 0xc1, 0x80, 0x11, 0x00, 0x00, // mov rcx, 0x1180
			0x48, 0x83, 0xe1, 0x01, // and rcx, 1
			0x48, 0x83, 0xc9, 0x01, // or rcx, 1
			0x48, 0xd1, 0xe1, // shl rcx, 1
			0x48, 0xd1, 0xe9, // shr rcx, 1
			0x48, 0xd1, 0xf9, // sar rcx, 1
			0x48, 0xf7, 0xd1, // not rcx
			0x48, 0xf7, 0xd9, // neg rcx
			0x48, 0x0f, 0xb6, 0xc9, // movzx rcx, cl
			0x48, 0x0f, 0xbe, 0xc9, // movsx rcx, cl
			0x0f, 0x94, 0xc1, // sete cl
			0x48, 0x8d, 0x4b, 0x08, // lea rcx, [rbx + 8] (non-RIP lea -> clear rcx)
			0x8e, 0xd8, // mov ds, ax (non-GPR dst -> intra_bb_clear reg->type != GPR)
			0x48, 0x8c, 0xd9, // mov rcx, ds (non-GPR src -> intra_bb_reg_key reg->type != GPR)
			0x48, 0x89, 0xe2, // mov rdx, rsp (untracked src reg)
			0x48, 0xc7, 0xc6, 0x80, 0x11, 0x00, 0x00, // mov rsi, 0x1180
			0x48, 0x31, 0xf6, // xor rsi, rsi (clear rsi slot -> count == 0)
			0x48, 0x89, 0xce, // mov rsi, rcx (cleared src reg)
			0x66, 0x89, 0xd9, // mov cx, bx (16-bit reg mov -> key < 0)
			0x66, 0xb9, 0x80, 0x11, // mov cx, 0x1180 (16-bit imm -> intra_bb_set key < 0)
			0x48, 0x8b, 0x0c, 0x50, // mov rcx, qword [rax + rdx*2] (regdelta/mul)
			0x48, 0x8b, 0x0c, 0x25, 0x80, 0x11, 0x00, 0x00, // mov rcx, qword [0x1180] (!s0->reg)
			0x49, 0x8b, 0x0c, 0x24, // mov rcx, qword [r12] (untracked base)
			0x48, 0x8b, 0x0e, // mov rcx, qword [rsi] (cleared base -> count == 0)
			0x66, 0x0f, 0x44, 0xcb, // cmove cx, bx (16-bit cmov)
			0x4c, 0x0f, 0x44, 0xe0, // cmove r12, rax (untracked dst)
			0x48, 0x0f, 0x44, 0xc8, // cmove rcx, rax (cleared dst)
			0x48, 0xc7, 0xc2, 0x80, 0x11, 0x00, 0x00, // mov rdx, 0x1180
			0x49, 0x0f, 0x44, 0xd4, // cmove rdx, r12 (untracked src)
			0x48, 0xc7, 0xc2, 0x80, 0x11, 0x00, 0x00, // mov rdx, 0x1180
			0x48, 0x0f, 0x44, 0xd1, // cmove rdx, rcx (cleared src)
			0x66, 0x01, 0xd9, // add cx, bx (16-bit add)
			0x49, 0x01, 0xc4, // add r12, rax (untracked dst)
			0x48, 0x01, 0xc1, // add rcx, rax (cleared dst)
			0x48, 0xc7, 0xc2, 0x80, 0x11, 0x00, 0x00, // mov rdx, 0x1180
			0x4c, 0x01, 0xe2, // add rdx, r12 (untracked src)
			0x48, 0xc7, 0xc2, 0x80, 0x11, 0x00, 0x00, // mov rdx, 0x1180
			0x48, 0x01, 0xca, // add rdx, rcx (cleared src)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, noops_clobbers_segs, sizeof(noops_clobbers_segs));
		rz_write_at_le64(img, 0x1188, 0x180);
		rz_write_at_le64(img, 0x11c0, 0x188);
		img[0x1c0] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x11c0, UT64_MAX, 2),
			"noops, seg loads, clobbers, and unrelated invalid ops preserve rax");

		// cmov with memory source and add with immediate source preserve unrelated tracked regs
		memset(img, 0x90, sizeof(img));
		const ut8 cmov_mem_preserve[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0x0f, 0x44, 0x08, // cmove rcx, qword [rax]
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, cmov_mem_preserve, sizeof(cmov_mem_preserve));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, UT64_MAX, 2),
			"cmov with mem src clears only dst, preserving rax");

		memset(img, 0x90, sizeof(img));
		const ut8 add_imm_preserve[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0x83, 0xc1, 0x10, // add rcx, 0x10 (unrelated)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, add_imm_preserve, sizeof(add_imm_preserve));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, UT64_MAX, 2),
			"add with imm src clears only dst, preserving rax");
	}

	// 2-way movsxd reg, reg and 2x2 cmov/add overflow exits
	{
		memset(img, 0x90, sizeof(img));
		const ut8 movsxd_two[] = {
			0xb9, 0x40, 0x00, 0x00, 0x00, // mov ecx, 0x40
			0xba, 0x50, 0x00, 0x00, 0x00, // mov edx, 0x50
			0x0f, 0x44, 0xca, // cmove ecx, edx
			0x48, 0x63, 0xc9, // movsxd rcx, ecx
			0x48, 0xc7, 0xc0, 0x40, 0x10, 0x00, 0x00, // mov rax, 0x1040
			0x48, 0x01, 0xc8, // add rax, rcx
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, movsxd_two, sizeof(movsxd_two));
		img[0x80] = img[0x90] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, 0x1090, 3),
			"2-way movsxd reg, reg resolves both targets");

		// 2-val cmov 2-val overflows mid-loop
		memset(img, 0x90, sizeof(img));
		const ut8 cmov_2x2[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0xc7, 0xc1, 0x90, 0x10, 0x00, 0x00, // mov rcx, 0x1090
			0x48, 0x0f, 0x44, 0xc1, // cmove rax, rcx
			0x48, 0xc7, 0xc2, 0xa0, 0x10, 0x00, 0x00, // mov rdx, 0x10a0
			0x48, 0xc7, 0xc3, 0xb0, 0x10, 0x00, 0x00, // mov rbx, 0x10b0
			0x48, 0x0f, 0x44, 0xd3, // cmove rdx, rbx
			0x48, 0x0f, 0x45, 0xc2, // cmovne rax, rdx (>2 -> mid-loop overflow)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, cmov_2x2, sizeof(cmov_2x2));
		img[0x80] = img[0x90] = img[0xa0] = img[0xb0] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"2x2 cmov overflow rejected");

		// 2-val add 2-val overflows mid-loop
		memset(img, 0x90, sizeof(img));
		const ut8 add_2x2[] = {
			0x48, 0xc7, 0xc0, 0x40, 0x10, 0x00, 0x00, // mov rax, 0x1040
			0x48, 0xc7, 0xc1, 0x50, 0x10, 0x00, 0x00, // mov rcx, 0x1050
			0x48, 0x0f, 0x44, 0xc1, // cmove rax, rcx
			0x48, 0xc7, 0xc2, 0x40, 0x00, 0x00, 0x00, // mov rdx, 0x40
			0x48, 0xc7, 0xc3, 0x60, 0x00, 0x00, 0x00, // mov rbx, 0x60
			0x48, 0x0f, 0x44, 0xd3, // cmove rdx, rbx
			0x48, 0x01, 0xd0, // add rax, rdx (4 values -> overflow)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, add_2x2, sizeof(add_2x2));
		img[0x80] = img[0x90] = img[0xa0] = img[0xb0] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"2x2 add overflow rejected");
	}

	// Memory load failure paths: non-4/8 width, addr overflow, unmapped, straddling end of map
	{
		memset(img, 0x90, sizeof(img));
		const ut8 mem_width2[] = {
			0x48, 0xc7, 0xc0, 0x40, 0x10, 0x00, 0x00, // mov rax, 0x1040
			0x66, 0x8b, 0x00, // mov ax, word [rax] (width 2)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, mem_width2, sizeof(mem_width2));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"width-2 memory load rejected");

		memset(img, 0x90, sizeof(img));
		const ut8 mem_ovf[] = {
			0x48, 0xb8, 0xfc, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // mov rax, -4
			0x48, 0x8b, 0x00, // mov rax, qword [rax] (UT64_ADD_OVFCHK)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, mem_ovf, sizeof(mem_ovf));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"overflowing memory load address rejected");

		memset(img, 0x90, sizeof(img));
		const ut8 mem_unmapped[] = {
			0x48, 0xc7, 0xc0, 0x00, 0x00, 0x05, 0x00, // mov rax, 0x50000
			0x48, 0x8b, 0x00, // mov rax, qword [rax]
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, mem_unmapped, sizeof(mem_unmapped));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"unmapped memory load rejected");

		memset(img, 0x90, sizeof(img));
		const ut8 mem_straddle[] = {
			0x48, 0xc7, 0xc0, 0xfc, 0x11, 0x00, 0x00, // mov rax, 0x11fc
			0x48, 0x8b, 0x00, // mov rax, qword [rax] (0x11fc..0x1203 straddles map end)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, mem_straddle, sizeof(mem_straddle));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"straddling end-of-map load rejected");
	}

	// Entry guards, non-CPU family, rsp write, non-simple mem stores, 3-operand has_s1
	{
		// Single-instruction BB (bb->ninstr < 2)
		memset(img, 0x90, sizeof(img));
		img[0] = 0xff;
		img[1] = 0xe0; // jmp rax
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"single-instruction rjmp BB skipped");

		// >128 instructions BB (bb->ninstr > INTRA_BB_MAX_INSTR)
		memset(img, 0x90, sizeof(img));
		for (size_t i = 0; i < 130; i++) {
			img[i * 2] = 0x85;
			img[i * 2 + 1] = 0xff; // test edi, edi
		}
		const ut8 tail_mov_jmp[] = {
			0x48, 0xc7, 0xc0, 0xc0, 0x11, 0x00, 0x00, // mov rax, 0x11c0
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};
		memcpy(img + 260, tail_mov_jmp, sizeof(tail_mov_jmp));
		img[0x1c0] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x11c0, UT64_MAX, 2),
			"over-128-instruction BB resolves within trailing 128-insn window");

		// Non-CPU family instruction (lfence -> RZ_ANALYSIS_OP_FAMILY_THREAD) resets state
		memset(img, 0x90, sizeof(img));
		const ut8 fence_reset[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x0f, 0xae, 0xe8, // lfence (RZ_ANALYSIS_OP_FAMILY_THREAD)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, fence_reset, sizeof(fence_reset));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"non-CPU lfence op resets tracked state");

		// Stack pointer write (sub rsp, 0x10) resets state
		memset(img, 0x90, sizeof(img));
		const ut8 rsp_write[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0x83, 0xec, 0x10, // sub rsp, 0x10
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, rsp_write, sizeof(rsp_write));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"rsp modification resets tracked state");

		// Indexed stack store [rsp + rcx] and absolute mem store [0x1040] reset state
		memset(img, 0x90, sizeof(img));
		const ut8 mem_store_idx[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0x89, 0x14, 0x0c, // mov qword [rsp + rcx], rdx
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, mem_store_idx, sizeof(mem_store_idx));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"indexed stack store resets tracked state");

		memset(img, 0x90, sizeof(img));
		const ut8 mem_store_abs[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0x89, 0x14, 0x25, 0x40, 0x10, 0x00, 0x00, // mov qword [0x1040], rdx
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, mem_store_abs, sizeof(mem_store_abs));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"absolute mem store resets tracked state");

		// 3-operand instruction (shld -> op_fillval populates src[1], has_s1 == true) resets state
		memset(img, 0x90, sizeof(img));
		const ut8 three_op[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0x0f, 0xa4, 0xd1, 0x01, // shld rcx, rdx, 1 (has_s1 == true)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, three_op, sizeof(three_op));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"3-operand shld resets tracked state");
	}

	// Target validation edge cases: 0, UT64_MAX, self-jmp, maxoff, jmpabove,
	// self-fcn-entry recursion, noreturn, noncode, non-x86 / 32-bit / jmptbl=false
	{
		// target == 0
		memset(img, 0x90, sizeof(img));
		const ut8 tgt_zero[] = {
			0x48, 0xc7, 0xc0, 0x00, 0x00, 0x00, 0x00, // mov rax, 0
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, tgt_zero, sizeof(tgt_zero));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"zero target rejected");

		// target == UT64_MAX
		memset(img, 0x90, sizeof(img));
		const ut8 tgt_max[] = {
			0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, tgt_max, sizeof(tgt_max));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"UT64_MAX target rejected");

		// target == jmp_addr (self-loop at 0x1009)
		memset(img, 0x90, sizeof(img));
		const ut8 tgt_self_jmp[] = {
			0x48, 0xc7, 0xc0, 0x09, 0x10, 0x00, 0x00, // mov rax, 0x1009
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, tgt_self_jmp, sizeof(tgt_self_jmp));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"self-jmp target rejected");

		// target == fcn->addr (self-entry jump allowed when jmpabove=true)
		memset(img, 0x90, sizeof(img));
		const ut8 tgt_fcn_entry[] = {
			0x48, 0xc7, 0xc0, 0x00, 0x10, 0x00, 0x00, // mov rax, 0x1000
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, tgt_fcn_entry, sizeof(tgt_fcn_entry));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1000, UT64_MAX, 1),
			"jump to own function entry allowed");

		// Custom option tests: maxoffset, jmpabove=false, noreturn, noncode, jmptbl=false
		const ut8 mov_1080_jmp[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};
		const ut8 mov_1010_jmp[] = {
			0x48, 0xc7, 0xc0, 0x10, 0x10, 0x00, 0x00, // mov rax, 0x1010
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};

		// target > jmp_addr + maxoff
		{
			memset(img, 0x90, sizeof(img));
			memcpy(img, mov_1080_jmp, sizeof(mov_1080_jmp));
			img[0x80] = 0xc3;
			RzCore *core = rz_core_new();
			mu_assert_notnull(core, "core");
			RzCoreFile *cf = rz_core_file_open(core, "malloc://0x400", RZ_PERM_RWX, 0x1000);
			mu_assert_notnull(cf, "open");
			rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x400);
			rz_config_set_string(core->config, "asm.arch", "x86");
			rz_config_set_integer(core->config, "asm.bits", 64);
			core->analysis->opt.jmptbl = true;
			core->analysis->opt.jmptbl_maxoffset = 0x20;
			mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write");
			RzAnalysisFunction *fcn = rz_analysis_create_function(
				core->analysis, "fcn_maxoff", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn, "fcn");
			rz_analysis_fcn(core->analysis, fcn, 0x1000, sizeof(img), RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *entry = rz_analysis_get_block_at(core->analysis, 0x1000);
			mu_assert_notnull(entry, "entry");
			mu_assert_eq(entry->jump, UT64_MAX, "target > jmp_addr + maxoff rejected");

			// target < jmp_addr - maxoff with jmpabove=true
			memset(img, 0x90, sizeof(img));
			img[0x10] = 0xc3;
			memcpy(img + 0x80, mov_1010_jmp, sizeof(mov_1010_jmp));
			mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write");
			RzAnalysisFunction *fcn2 = rz_analysis_create_function(
				core->analysis, "fcn_minoff", 0x1080, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn2, "fcn2");
			core->analysis->opt.jmpabove = true;
			rz_analysis_fcn(core->analysis, fcn2, 0x1080, 0x80, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b2 = rz_analysis_get_block_at(core->analysis, 0x1080);
			mu_assert_notnull(b2, "b2");
			mu_assert_eq(b2->jump, UT64_MAX, "target < jmp_addr - maxoff rejected");
			rz_core_free(core);
		}

		// jmpabove = false: reject target < fcn->addr, accept target >= fcn->addr
		{
			memset(img, 0x90, sizeof(img));
			img[0x10] = 0xc3;
			memcpy(img + 0x80, mov_1010_jmp, sizeof(mov_1010_jmp));
			RzCore *core = rz_core_new();
			mu_assert_notnull(core, "core");
			RzCoreFile *cf = rz_core_file_open(core, "malloc://0x400", RZ_PERM_RWX, 0x1000);
			mu_assert_notnull(cf, "open");
			rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x400);
			rz_config_set_string(core->config, "asm.arch", "x86");
			rz_config_set_integer(core->config, "asm.bits", 64);
			core->analysis->opt.jmptbl = true;
			core->analysis->opt.jmpabove = false;
			mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write");
			RzAnalysisFunction *fcn_below = rz_analysis_create_function(
				core->analysis, "fcn_below", 0x1080, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_below, "fcn_below");
			rz_analysis_fcn(core->analysis, fcn_below, 0x1080, 0x80, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_below = rz_analysis_get_block_at(core->analysis, 0x1080);
			mu_assert_notnull(b_below, "b_below");
			mu_assert_eq(b_below->jump, UT64_MAX, "jmpabove=false rejects target < fcn->addr");

			// Forward jump with jmpabove=false & noncode=true succeeds (jump to 0x10c0, avoiding fcn_below at 0x1080)
			const ut8 mov_10c0_jmp[] = {
				0x48, 0xc7, 0xc0, 0xc0, 0x10, 0x00, 0x00, // mov rax, 0x10c0
				0x85, 0xff, // test edi, edi
				0xff, 0xe0 // jmp rax
			};
			memset(img, 0x90, sizeof(img));
			memcpy(img, mov_10c0_jmp, sizeof(mov_10c0_jmp));
			img[0xc0] = 0xc3;
			mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write");
			core->analysis->opt.noncode = true;
			RzAnalysisFunction *fcn_fwd = rz_analysis_create_function(
				core->analysis, "fcn_fwd", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_fwd, "fcn_fwd");
			rz_analysis_fcn(core->analysis, fcn_fwd, 0x1000, 0x40, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_fwd = rz_analysis_get_block_at(core->analysis, 0x1000);
			mu_assert_notnull(b_fwd, "b_fwd");
			mu_assert_eq(b_fwd->jump, 0x10c0, "jmpabove=false + noncode=true accepts forward target");
			rz_core_free(core);
		}

		// noreturn target rejected; jmptbl=false skipped; 32-bit x86 skipped; arm64 skipped
		{
			memset(img, 0x90, sizeof(img));
			memcpy(img, mov_1080_jmp, sizeof(mov_1080_jmp));
			img[0x80] = 0xc3;
			RzCore *core = rz_core_new();
			mu_assert_notnull(core, "core");
			RzCoreFile *cf = rz_core_file_open(core, "malloc://0x400", RZ_PERM_RWX, 0x1000);
			mu_assert_notnull(cf, "open");
			rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x400);
			rz_config_set_string(core->config, "asm.arch", "x86");
			rz_config_set_integer(core->config, "asm.bits", 64);
			core->analysis->opt.jmptbl = true;
			mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write");
			rz_analysis_noreturn_add(core->analysis, NULL, 0x1080);
			RzAnalysisFunction *fcn_nr = rz_analysis_create_function(
				core->analysis, "fcn_nr", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_nr, "fcn_nr");
			rz_analysis_fcn(core->analysis, fcn_nr, 0x1000, sizeof(img), RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_nr = rz_analysis_get_block_at(core->analysis, 0x1000);
			mu_assert_notnull(b_nr, "b_nr");
			mu_assert_eq(b_nr->jump, UT64_MAX, "noreturn target rejected");

			// jmptbl = false
			core->analysis->opt.jmptbl = false;
			RzAnalysisFunction *fcn_nojt = rz_analysis_create_function(
				core->analysis, "fcn_nojt", 0x1100, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_nojt, "fcn_nojt");
			mu_assert_true(rz_io_write_at(core->io, 0x1100, mov_1080_jmp, sizeof(mov_1080_jmp)), "write nojt");
			rz_analysis_fcn(core->analysis, fcn_nojt, 0x1100, 0x40, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_nojt = rz_analysis_get_block_at(core->analysis, 0x1100);
			mu_assert_notnull(b_nojt, "b_nojt");
			mu_assert_eq(b_nojt->jump, UT64_MAX, "jmptbl=false skips resolver");

			// 32-bit x86 (with intervening test so op_is_known_reg_jump does not intercept)
			core->analysis->opt.jmptbl = true;
			rz_config_set_integer(core->config, "asm.bits", 32);
			const ut8 x86_32_jmp[] = { 0xb8, 0x80, 0x10, 0x00, 0x00, 0x85, 0xff, 0xff, 0xe0 }; // mov eax, 0x1080; test edi, edi; jmp eax
			mu_assert_true(rz_io_write_at(core->io, 0x1140, x86_32_jmp, sizeof(x86_32_jmp)), "write x86-32");
			RzAnalysisFunction *fcn_32 = rz_analysis_create_function(
				core->analysis, "fcn_x86_32", 0x1140, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_32, "fcn_32");
			rz_analysis_fcn(core->analysis, fcn_32, 0x1140, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_32 = rz_analysis_get_block_at(core->analysis, 0x1140);
			mu_assert_notnull(b_32, "b_32");
			mu_assert_eq(b_32->jump, UT64_MAX, "x86-32 skips resolver");

			// Huge jmptbl_maxoffset exercises 0-floor clamping and high map exercises UT64_MAX-ceiling clamping
			rz_config_set_integer(core->config, "asm.bits", 64);
			core->analysis->opt.jmptbl_maxoffset = UT32_MAX;
			core->analysis->opt.jmpabove = true;
			rz_analysis_noreturn_drop(core->analysis, "0x1080");
			const ut8 mov_10a0_jmp[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x85, 0xff, // test edi, edi
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1160, mov_10a0_jmp, sizeof(mov_10a0_jmp)), "write ovf maxoff");
			ut8 ret_op = 0xc3;
			mu_assert_true(rz_io_write_at(core->io, 0x10a0, &ret_op, 1), "write ret at 0x10a0");
			RzAnalysisFunction *fcn_ovf = rz_analysis_create_function(
				core->analysis, "fcn_ovf_maxoff", 0x1160, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_ovf, "fcn_ovf");
			rz_analysis_fcn(core->analysis, fcn_ovf, 0x1160, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_ovf = rz_analysis_get_block_at(core->analysis, 0x1160);
			mu_assert_notnull(b_ovf, "b_ovf");
			mu_assert_eq(b_ovf->jump, 0x10a0, "huge maxoffset skips underflow check cleanly");

			// High address near UT64_MAX exercises UT64_ADD_OVFCHK(jmp_addr, maxoff)
			const ut64 hi_base = 0xfffffffffffff000ULL;
			RzCoreFile *cf_top = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, hi_base);
			mu_assert_notnull(cf_top, "open top map");
			rz_io_map_add(core->io, cf_top->fd, RZ_PERM_RWX, 0, hi_base, 0x200);
			const ut8 hi_lea_jmp[] = {
				0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [rip + 0x79] -> hi_base + 0x80
				0x85, 0xff, // test edi, edi
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, hi_base, hi_lea_jmp, sizeof(hi_lea_jmp)), "write hi_lea_jmp");
			mu_assert_true(rz_io_write_at(core->io, hi_base + 0x80, &ret_op, 1), "write hi ret");
			RzAnalysisFunction *fcn_top = rz_analysis_create_function(
				core->analysis, "fcn_top_ovf", hi_base, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_top, "fcn_top");
			rz_analysis_fcn(core->analysis, fcn_top, hi_base, 0x100, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_top = rz_analysis_get_block_at(core->analysis, hi_base);
			mu_assert_notnull(b_top, "b_top");
			mu_assert_eq(b_top->jump, hi_base + 0x80, "high addr skips UT64_ADD_OVFCHK cleanly");

			// lea with iop.ptr == 0 at 0x1000 exercises iop.ptr == 0 branch
			const ut8 lea_zero_ptr[] = {
				0x48, 0x8d, 0x0d, 0xf9, 0xef, 0xff, 0xff, // lea rcx, [rip - 0x1007] -> ptr == 0
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x85, 0xff, // test edi, edi
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1000, lea_zero_ptr, sizeof(lea_zero_ptr)), "write lea_zero_ptr");
			rz_analysis_function_delete(fcn_nr);
			RzAnalysisFunction *fcn_zptr = rz_analysis_create_function(
				core->analysis, "fcn_zptr", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_zptr, "fcn_zptr");
			rz_analysis_fcn(core->analysis, fcn_zptr, 0x1000, 0x40, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_zptr = rz_analysis_get_block_at(core->analysis, 0x1000);
			mu_assert_notnull(b_zptr, "b_zptr");
			mu_assert_eq(b_zptr->jump, 0x10a0, "lea ptr==0 cleared rcx without breaking rax");

			// Standard switch jump table sets bb->switch_op != NULL, skipping intra-BB resolver
			const ut8 jmptbl_code[] = {
				0x83, 0xff, 0x02, // 0x1050: cmp edi, 2
				0x77, 0x15, // 0x1053: ja 0x106a
				0x48, 0x8d, 0x05, 0x14, 0x00, 0x00, 0x00, // 0x1055: lea rax, [rip + 0x14] -> 0x1070
				0x48, 0x63, 0x14, 0xb8, // 0x105c: movsxd rdx, dword [rax + rdi*4]
				0x48, 0x01, 0xd0, // 0x1060: add rax, rdx
				0xff, 0xe0, // 0x1063: jmp rax
				0x90, 0x90, 0x90, 0x90, 0x90, // pad to 0x106a
				0xc3 // 0x106a: ret
			};
			ut8 jt_img[0x40];
			memset(jt_img, 0x90, sizeof(jt_img));
			memcpy(jt_img, jmptbl_code, sizeof(jmptbl_code));
			rz_write_at_le32(jt_img, 0x10, 0x20); // 0x1070 + 0x10 = 0x1080
			rz_write_at_le32(jt_img, 0x14, 0x24); // 0x1070 + 0x14 = 0x1084
			rz_write_at_le32(jt_img, 0x18, 0x28); // 0x1070 + 0x18 = 0x1088
			jt_img[0x30] = 0xc3; // 0x1080
			jt_img[0x34] = 0xc3; // 0x1084
			jt_img[0x38] = 0xc3; // 0x1088
			mu_assert_true(rz_io_write_at(core->io, 0x1050, jt_img, sizeof(jt_img)), "write jmptbl");
			RzAnalysisFunction *fcn_jt = rz_analysis_create_function(
				core->analysis, "fcn_jt", 0x1050, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_jt, "fcn_jt");
			rz_analysis_fcn(core->analysis, fcn_jt, 0x1050, sizeof(jt_img), RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_jt = rz_analysis_get_block_at(core->analysis, 0x1055);
			mu_assert_notnull(b_jt, "b_jt");
			mu_assert_notnull(b_jt->switch_op, "standard jmptbl sets bb->switch_op");

			// Non-x86 (arm64 br x0)
			rz_config_set_string(core->config, "asm.arch", "arm");
			rz_config_set_integer(core->config, "asm.bits", 64);
			const ut8 arm64_br[] = { 0x00, 0x00, 0x1f, 0xd6 }; // br x0
			mu_assert_true(rz_io_write_at(core->io, 0x1180, arm64_br, sizeof(arm64_br)), "write arm64");
			RzAnalysisFunction *fcn_arm = rz_analysis_create_function(
				core->analysis, "fcn_arm64", 0x1180, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_arm, "fcn_arm");
			rz_analysis_fcn(core->analysis, fcn_arm, 0x1180, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_arm = rz_analysis_get_block_at(core->analysis, 0x1180);
			mu_assert_notnull(b_arm, "b_arm");
			mu_assert_eq(b_arm->jump, UT64_MAX, "arm64 skips resolver");

			// Soundness & coverage cases on x86-64:
			rz_config_set_string(core->config, "asm.arch", "x86");
			rz_config_set_integer(core->config, "asm.bits", 64);

			// 1) btc rax, 0 mutates rax (CMP with ACC_W) -> must not resolve stale target
			const ut8 btc_case[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x48, 0x0f, 0xba, 0xf8, 0x00, // btc rax, 0
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x11a0, btc_case, sizeof(btc_case)), "write btc_case");
			RzAnalysisFunction *f_btc = rz_analysis_create_function(core->analysis, "f_btc", 0x11a0, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_btc, 0x11a0, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x11a0)->jump, UT64_MAX, "btc invalidates rax");

			// 2) cmpsq mutates rsi/rdi -> must not be treated as no-op
			const ut8 cmps_case[] = {
				0x48, 0xc7, 0xc6, 0xa0, 0x10, 0x00, 0x00, // mov rsi, 0x10a0
				0x48, 0xa7, // cmpsq
				0xff, 0xe6 // jmp rsi
			};
			mu_assert_true(rz_io_write_at(core->io, 0x11c0, cmps_case, sizeof(cmps_case)), "write cmps_case");
			RzAnalysisFunction *f_cmps = rz_analysis_create_function(core->analysis, "f_cmps", 0x11c0, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_cmps, 0x11c0, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x11c0)->jump, UT64_MAX, "cmpsq resets state");

			// 3) xchg qword [rsp + 8], rax overwrites rax -> must not be skipped as stack spill
			const ut8 xchg_case[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x48, 0x87, 0x44, 0x24, 0x08, // xchg [rsp+8], rax
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x11e0, xchg_case, sizeof(xchg_case)), "write xchg_case");
			RzAnalysisFunction *f_xchg = rz_analysis_create_function(core->analysis, "f_xchg", 0x11e0, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_xchg, 0x11e0, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x11e0)->jump, UT64_MAX, "xchg [rsp] invalidates rax");

			// 4) adc / sbb / movbe must not propagate as plain add / sub / mov
			const ut8 adc_case[] = {
				0x48, 0xc7, 0xc0, 0x90, 0x10, 0x00, 0x00, // mov rax, 0x1090
				0x48, 0xc7, 0xc3, 0x10, 0x00, 0x00, 0x00, // mov rbx, 0x10
				0x48, 0x11, 0xd8, // adc rax, rbx
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1200, adc_case, sizeof(adc_case)), "write adc_case");
			RzAnalysisFunction *f_adc = rz_analysis_create_function(core->analysis, "f_adc", 0x1200, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_adc, 0x1200, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x1200)->jump, UT64_MAX, "adc does not propagate");

			const ut8 sbb_case[] = {
				0x48, 0xc7, 0xc0, 0xb0, 0x10, 0x00, 0x00, // mov rax, 0x10b0
				0x48, 0xc7, 0xc3, 0x10, 0x00, 0x00, 0x00, // mov rbx, 0x10
				0x48, 0x19, 0xd8, // sbb rax, rbx
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1220, sbb_case, sizeof(sbb_case)), "write sbb_case");
			RzAnalysisFunction *f_sbb = rz_analysis_create_function(core->analysis, "f_sbb", 0x1220, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_sbb, 0x1220, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x1220)->jump, UT64_MAX, "sbb does not propagate");

			ut8 ptr_slot[8];
			rz_write_le64(ptr_slot, 0x10a0);
			mu_assert_true(rz_io_write_at(core->io, 0x12f0, ptr_slot, sizeof(ptr_slot)), "write ptr_slot");
			const ut8 movbe_case[] = {
				0x48, 0xc7, 0xc3, 0xf0, 0x12, 0x00, 0x00, // mov rbx, 0x12f0
				0x48, 0x0f, 0x38, 0xf0, 0x03, // movbe rax, [rbx]
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1240, movbe_case, sizeof(movbe_case)), "write movbe_case");
			RzAnalysisFunction *f_movbe = rz_analysis_create_function(core->analysis, "f_movbe", 0x1240, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_movbe, 0x1240, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x1240)->jump, UT64_MAX, "movbe does not propagate");

			// 5) rol rcx, 1 clobbers only rcx (dst) and preserves rax
			const ut8 rol_case[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x48, 0xd1, 0xc1, // rol rcx, 1
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1260, rol_case, sizeof(rol_case)), "write rol_case");
			RzAnalysisFunction *f_rol = rz_analysis_create_function(core->analysis, "f_rol", 0x1260, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_rol, 0x1260, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x1260)->jump, 0x10a0, "rol rcx preserves rax");

			// 6) imp. flag rejection
			rz_flag_set(core->flags, "sym.imp.exit", 0x10a0, 1);
			const ut8 imp_case[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x90, // nop
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x12a0, imp_case, sizeof(imp_case)), "write imp_case");
			RzAnalysisFunction *f_imp = rz_analysis_create_function(core->analysis, "f_imp", 0x12a0, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_imp, 0x12a0, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x12a0)->jump, UT64_MAX, "imp. target rejected");

			// 7) repe cmpsb, rep movsq, movsx (16->64/32 reg/mem), movzx (16->64 reg/mem),
			//    indexed load, cmp mem-reg, cmove mem, add imm, non-imp flag, and 16-bit mov ax
			rz_flag_unset_name(core->flags, "sym.imp.exit");
			rz_flag_set(core->flags, "sym.local_target", 0x10a0, 1);
			const ut8 cmp_mem_local_flag[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x48, 0x39, 0x18, // cmp qword [rax], rbx (mem-reg no-op)
				0x66, 0xb9, 0x34, 0x12, // mov cx, 0x1234 (16-bit reg -> intra_bb_reg_key < 0)
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x12b0, cmp_mem_local_flag, sizeof(cmp_mem_local_flag)), "write cmp_mem_local_flag");
			RzAnalysisFunction *f_cmlf = rz_analysis_create_function(core->analysis, "f_cmlf", 0x12b0, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_cmlf, 0x12b0, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x12b0)->jump, 0x10a0, "cmp mem-reg and non-imp flag resolve");
			rz_flag_unset_name(core->flags, "sym.local_target");

			const ut8 rep_cmps_case[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0xf3, 0xa6, // repe cmpsb
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x12c0, rep_cmps_case, sizeof(rep_cmps_case)), "write rep_cmps_case");
			RzAnalysisFunction *f_rcmps = rz_analysis_create_function(core->analysis, "f_rcmps", 0x12c0, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_rcmps, 0x12c0, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x12c0)->jump, UT64_MAX, "repe cmpsb resets state");

			const ut8 rep_movs_case[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0xf3, 0x48, 0xa5, // rep movsq
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1300, rep_movs_case, sizeof(rep_movs_case)), "write rep_movs_case");
			RzAnalysisFunction *f_rmovs = rz_analysis_create_function(core->analysis, "f_rmovs", 0x1300, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_rmovs, 0x1300, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x1300)->jump, UT64_MAX, "rep movsq resets state");

			const ut8 movsx_reg_case[] = {
				0x48, 0xc7, 0xc3, 0xa0, 0x10, 0x00, 0x00, // mov rbx, 0x10a0
				0x0f, 0xbf, 0xc3, // movsx eax, bx (dreg->size == 32)
				0x48, 0x0f, 0xb7, 0xc3, // movzx rax, bx (size mismatch, !sign)
				0x48, 0x0f, 0xbf, 0xc3, // movsx rax, bx (sign, !is_sxd)
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1320, movsx_reg_case, sizeof(movsx_reg_case)), "write movsx_reg_case");
			RzAnalysisFunction *f_msxr = rz_analysis_create_function(core->analysis, "f_msxr", 0x1320, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_msxr, 0x1320, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x1320)->jump, UT64_MAX, "movsx/movzx reg16 does not propagate");

			const ut8 movsx_mem_case[] = {
				0x48, 0xc7, 0xc3, 0xf0, 0x12, 0x00, 0x00, // mov rbx, 0x12f0
				0x48, 0x0f, 0xb7, 0x03, // movzx rax, word [rbx] (width*8 != dreg->size)
				0x48, 0x8b, 0x04, 0x0b, // mov rax, qword [rbx + rcx] (regdelta != NULL)
				0x48, 0x0f, 0xbf, 0x03, // movsx rax, word [rbx]
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1340, movsx_mem_case, sizeof(movsx_mem_case)), "write movsx_mem_case");
			RzAnalysisFunction *f_msxm = rz_analysis_create_function(core->analysis, "f_msxm", 0x1340, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_msxm, 0x1340, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x1340)->jump, UT64_MAX, "movsx/movzx/indexed mem does not propagate");

			const ut8 cmov_mem_add_imm_case[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x48, 0x0f, 0x44, 0x03, // cmove rax, qword [rbx] (clears rax)
				0x48, 0x83, 0xc0, 0x10, // add rax, 0x10 (imm add clears rax)
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1360, cmov_mem_add_imm_case, sizeof(cmov_mem_add_imm_case)), "write cmov_mem_add_imm");
			RzAnalysisFunction *f_cmai = rz_analysis_create_function(core->analysis, "f_cmai", 0x1360, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_cmai, 0x1360, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x1360)->jump, UT64_MAX, "cmov mem and add imm clear dst");

			// 8) Verify MOVBE still populates RZ_ANALYSIS_OP_MASK_VAL dst/src[0] after REV classification
			const ut8 movbe_insn[] = { 0x48, 0x0f, 0x38, 0xf0, 0x03 }; // movbe rax, [rbx]
			RzAnalysisOp mop = { 0 };
			rz_analysis_op_init(&mop);
			int mlen = rz_analysis_op(core->analysis, &mop, 0x1247, movbe_insn, sizeof(movbe_insn),
				RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
			mu_assert_eq(mlen, 5, "movbe length");
			mu_assert_eq(mop.type & RZ_ANALYSIS_OP_TYPE_MASK, RZ_ANALYSIS_OP_TYPE_REV, "movbe type is REV");
			mu_assert_notnull(mop.dst, "movbe dst populated");
			mu_assert_eq(mop.dst->type, RZ_ANALYSIS_VAL_REG, "movbe dst is reg");
			mu_assert_notnull(mop.src[0], "movbe src[0] populated");
			mu_assert_eq(mop.src[0]->type, RZ_ANALYSIS_VAL_MEM, "movbe src[0] is mem");
			rz_analysis_op_fini(&mop);

			rz_core_free(core);
		}
	}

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
	mu_run_test(test_indirect_reg_branch_resolution);
	return tests_passed != tests_run;
}

mu_main(all_tests)
