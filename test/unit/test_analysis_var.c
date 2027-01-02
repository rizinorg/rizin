// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include "analysis_private.h"
#include <rz_core.h>
#include "test_config.h"
#include "minunit.h"

static bool sanitize_instr_acc(void *user, const ut64 k, const void *v) {
	RzPVector *vec = (RzPVector *)v;
	void **it;
	rz_pvector_foreach (vec, it) {
		RzAnalysisVar *var = *it;
		RzAnalysisVarAccess *acc;
		bool found = false;
		rz_vector_foreach (&var->accesses, acc) {
			if (acc->offset == (st64)k) {
				found = true;
				break;
			}
		}
		mu_assert("instr refs var, but var does not ref instr", found);
	}
	return true;
}

static bool sanitize(RzAnalysisFunction *fcn) {
	ht_up_foreach(fcn->inst_vars, sanitize_instr_acc, NULL);

	void **it;
	rz_pvector_foreach (&fcn->vars, it) {
		RzAnalysisVar *var = *it;
		RzAnalysisVarAccess *acc;
		rz_vector_foreach (&var->accesses, acc) {
			RzPVector *iaccs = ht_up_find(fcn->inst_vars, acc->offset, NULL);
			mu_assert("var refs instr but instr does not ref var", rz_pvector_contains(iaccs, var));
		}
	}
	return true;
}

#define assert_sane(analysis) \
	do { \
		RzListIter *ass_it; \
		RzAnalysisFunction *ass_fcn; \
		rz_list_foreach ((analysis)->fcns, ass_it, ass_fcn) { \
			if (!sanitize(ass_fcn)) { \
				return false; \
			} \
		} \
	} while (0);

static RzAnalysisVar *set_var_str(RzAnalysisFunction *fcn, RzAnalysisVarStorage *stor, const char *type, int size, const char *name) {
	RzType *ttype = rz_type_parse_string_single(fcn->analysis->typedb->parser, type, NULL);
	if (!ttype) {
		return NULL;
	}
	RzAnalysisVar *ret = rz_analysis_function_set_var(fcn, stor, ttype, size, name);
	rz_type_free(ttype);
	return ret;
}

bool test_rz_analysis_var() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 64);

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "fcn", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	assert_sane(analysis);

	// creating variables and renaming

	RzAnalysisVarStorage stor;
	rz_analysis_var_storage_init_stack(&stor, -0x10);
	RzAnalysisVar *a = set_var_str(fcn, &stor, "char *", 8, "random_name");
	mu_assert_notnull(a, "create a var");
	mu_assert_streq(a->name, "random_name", "var name");
	mu_assert_false(rz_analysis_var_is_arg(a), "negative stack offset is local var");
	bool succ = rz_analysis_var_rename(a, "var_a", false);
	mu_assert("rename success", succ);
	mu_assert_streq(a->name, "var_a", "var name after rename");

	rz_analysis_var_storage_init_stack(&stor, 8);
	RzAnalysisVar *b = set_var_str(fcn, &stor, "char *", 8, "var_a");
	mu_assert_null(b, "create a var with the same name");
	b = set_var_str(fcn, &stor, "char *", 8, "new_var");
	mu_assert_notnull(b, "create a var with another name");
	mu_assert_streq(b->name, "new_var", "var name");
	mu_assert_true(rz_analysis_var_is_arg(b), "positive stack offset is arg");
	succ = rz_analysis_var_rename(b, "random_name", false);
	mu_assert("rename success", succ);
	mu_assert_streq(b->name, "random_name", "var name after rename");
	succ = rz_analysis_var_rename(b, "var_a", false);
	mu_assert("rename failed", !succ);
	mu_assert_streq(b->name, "random_name", "var name after failed rename");
	succ = rz_analysis_var_rename(b, "\xce\xb5", false);
	mu_assert("rename to a non-ASCII name", succ);
	mu_assert_streq(b->name, "\xce\xb5", "var name after rename");
	succ = rz_analysis_var_rename(b, "4var", false);
	mu_assert("rename to a name starting with a digit", !succ);
	mu_assert_streq(b->name, "\xce\xb5", "var name after failed rename");
	succ = rz_analysis_var_rename(b, "var_b", false);
	mu_assert("rename success", succ);
	mu_assert_streq(b->name, "var_b", "var name after rename");

	rz_analysis_var_storage_init_reg(&stor, "rax");
	RzAnalysisVar *c = set_var_str(fcn, &stor, "int64_t", 8, "arg42");
	mu_assert_notnull(c, "create a var");
	mu_assert_false(rz_analysis_var_is_arg(c), "rz_analysis_var_is_arg based on call conversion");

	// querying variables

	RzAnalysisVar *v = rz_analysis_function_get_reg_var_at(fcn, "rbx");
	mu_assert_null(v, "get no var (reg)");
	v = rz_analysis_function_get_reg_var_at(fcn, "rax");
	mu_assert_ptreq(v, c, "get var (reg)");
	v = rz_analysis_function_get_stack_var_at(fcn, -0xf);
	mu_assert_null(v, "get no var (stack)");
	v = rz_analysis_function_get_stack_var_at(fcn, -0x10);
	mu_assert_ptreq(v, a, "get var (stack)");

	v = rz_analysis_function_get_var_byname(fcn, "random_name");
	mu_assert_null(v, "nonsense name");
	v = rz_analysis_function_get_var_byname(fcn, "var_a");
	mu_assert_ptreq(v, a, "get var by name");

	// accesses

	rz_analysis_var_set_access(a, "rsp", 0x120, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, 42);
	rz_analysis_var_set_access(a, "rbp", 0x130, RZ_ANALYSIS_VAR_ACCESS_TYPE_WRITE, 13);
	rz_analysis_var_set_access(b, "rsp", 0x120, RZ_ANALYSIS_VAR_ACCESS_TYPE_WRITE, 123);
	rz_analysis_var_set_access(b, "rbp", 0x10, RZ_ANALYSIS_VAR_ACCESS_TYPE_WRITE, -100);

	RzPVector *used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x123);
	mu_assert("no used vars", !used_vars || rz_pvector_len(used_vars));
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x130);
	mu_assert_eq(rz_pvector_len(used_vars), 1, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, a));
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x120);
	mu_assert_eq(rz_pvector_len(used_vars), 2, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, a));
	mu_assert("used vars", rz_pvector_contains(used_vars, b));
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x10);
	mu_assert_eq(rz_pvector_len(used_vars), 1, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, b));

	assert_sane(analysis);

	// relocate function

	rz_analysis_function_relocate(fcn, 0xffffffffffff0100UL);
	assert_sane(analysis);

	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0xffffffffffff0130UL); // addresses should stay the same
	mu_assert("no used vars", !used_vars || rz_pvector_len(used_vars));
	rz_analysis_var_set_access(a, "rbp", 0xffffffffffff0130UL, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, 42);
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0xffffffffffff0130UL);
	mu_assert_eq(rz_pvector_len(used_vars), 1, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, a));

	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x123);
	mu_assert("no used vars", !used_vars || rz_pvector_len(used_vars));
	rz_analysis_var_set_access(a, "rbp", 0x123, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, 42);
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x123);
	mu_assert_eq(rz_pvector_len(used_vars), 1, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, a));

	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x130);
	mu_assert_eq(rz_pvector_len(used_vars), 1, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, a));
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x120);
	mu_assert_eq(rz_pvector_len(used_vars), 2, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, a));
	mu_assert("used vars", rz_pvector_contains(used_vars, b));
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x10);
	mu_assert_eq(rz_pvector_len(used_vars), 1, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, b));

	rz_analysis_function_relocate(fcn, 0x8000000000000010);
	assert_sane(analysis);

	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x8000000000000100);
	mu_assert("no used vars", !used_vars || rz_pvector_len(used_vars));
	rz_analysis_var_set_access(a, "rbp", 0x8000000000000100, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, 987321);
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x8000000000000100);
	mu_assert_eq(rz_pvector_len(used_vars), 1, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, a));

	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x7ffffffffffffe00);
	mu_assert("no used vars", !used_vars || rz_pvector_len(used_vars));
	rz_analysis_var_set_access(a, "rbp", 0x7ffffffffffffe00, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, 777);
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x7ffffffffffffe00);
	mu_assert_eq(rz_pvector_len(used_vars), 1, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, a));

	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0xffffffffffff0130UL);
	mu_assert_eq(rz_pvector_len(used_vars), 1, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, a));
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x123);
	mu_assert_eq(rz_pvector_len(used_vars), 1, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, a));
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x130);
	mu_assert_eq(rz_pvector_len(used_vars), 1, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, a));
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x120);
	mu_assert_eq(rz_pvector_len(used_vars), 2, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, a));
	mu_assert("used vars", rz_pvector_contains(used_vars, b));

	assert_sane(analysis);

	rz_analysis_var_delete(a);
	assert_sane(analysis);

	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0xffffffffffff0130UL);
	mu_assert("used vars count", !used_vars || !rz_pvector_len(used_vars));
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x123);
	mu_assert("used vars count", !used_vars || !rz_pvector_len(used_vars));
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x130);
	mu_assert("used vars count", !used_vars || !rz_pvector_len(used_vars));
	used_vars = rz_analysis_function_get_vars_used_at(fcn, 0x120);
	mu_assert_eq(rz_pvector_len(used_vars), 1, "used vars count");
	mu_assert("used vars", rz_pvector_contains(used_vars, b));

	rz_analysis_var_delete(b);
	rz_analysis_var_delete(c);

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_function_get_stack_var_in() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 64);

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "fcn", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	assert_sane(analysis);

	RzAnalysisVarStorage stor;
	rz_analysis_var_storage_init_stack(&stor, -0x10);
	RzAnalysisVar *a = set_var_str(fcn, &stor, "char *", 8, "var_10h");
	mu_assert_notnull(a, "create var");
	rz_analysis_var_storage_init_stack(&stor, -0x18);
	RzAnalysisVar *b = set_var_str(fcn, &stor, "uint64_t", 8, "var_18h");
	mu_assert_notnull(b, "create var");
	rz_analysis_var_storage_init_stack(&stor, 8);
	RzAnalysisVar *c = set_var_str(fcn, &stor, "char *", 8, "arg_8h");
	mu_assert_notnull(c, "create var");
	assert_sane(analysis);

	RzAnalysisVar *var = rz_analysis_function_get_stack_var_in(fcn, -0x10);
	mu_assert_ptreq(var, a, "var_in");
	var = rz_analysis_function_get_stack_var_at(fcn, -0x10);
	mu_assert_ptreq(var, a, "var_at");

	var = rz_analysis_function_get_stack_var_in(fcn, -0xf);
	mu_assert_ptreq(var, a, "var_in");
	var = rz_analysis_function_get_stack_var_at(fcn, -0xf);
	mu_assert_null(var, "var_at");

	var = rz_analysis_function_get_stack_var_in(fcn, 7);
	mu_assert_ptreq(var, a, "var_in");
	var = rz_analysis_function_get_stack_var_at(fcn, 7);
	mu_assert_null(var, "var_at");

	var = rz_analysis_function_get_stack_var_in(fcn, 8);
	mu_assert_ptreq(var, c, "var_in");
	var = rz_analysis_function_get_stack_var_at(fcn, 8);
	mu_assert_ptreq(var, c, "var_at");

	var = rz_analysis_function_get_stack_var_in(fcn, 99999);
	mu_assert_ptreq(var, c, "var_in");
	var = rz_analysis_function_get_stack_var_at(fcn, 99999);
	mu_assert_null(var, "var_at");

	var = rz_analysis_function_get_stack_var_in(fcn, -0x17);
	mu_assert_ptreq(var, b, "var_in");
	var = rz_analysis_function_get_stack_var_at(fcn, -0x17);
	mu_assert_null(var, "var_at");

	var = rz_analysis_function_get_stack_var_in(fcn, -0x18);
	mu_assert_ptreq(var, b, "var_in");
	var = rz_analysis_function_get_stack_var_at(fcn, -0x18);
	mu_assert_ptreq(var, b, "var_at");

	var = rz_analysis_function_get_stack_var_in(fcn, -0x19);
	mu_assert_null(var, "var_in");
	var = rz_analysis_function_get_stack_var_at(fcn, -0x19);
	mu_assert_null(var, "var_at");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_function_var_expr_for_reg_access_at() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 64);
	rz_type_db_init(analysis->typedb, TEST_BUILD_TYPES_DIR, NULL, 64, NULL);

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "fcn", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	fcn->bp_off = 8;
	assert_sane(analysis);

	RzType *struct_type = rz_type_parse_string_single(analysis->typedb->parser, "struct MyStruct { uint32_t a; uint32_t b; };", NULL);
	mu_assert_notnull(struct_type, "parse struct");

	RzAnalysisVarStorage stor;
	rz_analysis_var_storage_init_stack(&stor, -0x10);
	RzAnalysisVar *a = set_var_str(fcn, &stor, "char *", 0, "var_10h");
	mu_assert_notnull(a, "create var");
	ut64 a_size = rz_analysis_var_size(analysis, a);
	mu_assert_eq(a_size, 64, "var size");
	rz_analysis_var_storage_init_stack(&stor, -0x18);
	RzAnalysisVar *b = rz_analysis_function_set_var(fcn, &stor, struct_type, 0, "var_18h");
	mu_assert_notnull(b, "create var");
	ut64 b_size = rz_analysis_var_size(analysis, b);
	mu_assert_eq(b_size, 64, "var size");
	rz_analysis_var_storage_init_stack(&stor, 8);
	RzAnalysisVar *c = set_var_str(fcn, &stor, "char *", 0, "arg_8h");
	mu_assert_notnull(c, "create var");
	ut64 c_size = rz_analysis_var_size(analysis, c);
	mu_assert_eq(c_size, 64, "var size");
	rz_type_free(struct_type);
	assert_sane(analysis);

	// bp-based access, uses fcn->bp_off

	char *s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rbp", -8);
	mu_assert_streq_free(s, "var_10h", "expr from stack for bp");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rbp", -3);
	mu_assert_streq_free(s, "var_10h + 0x5", "expr from stack for bp with offset");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rbp", -42);
	mu_assert_null(s, "expr from stack for bp oob");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rbp", -0x10);
	mu_assert_streq_free(s, "var_18h.a", "expr from stack for bp in struct");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rbp", -0xc);
	mu_assert_streq_free(s, "var_18h.b", "expr from stack for bp in struct");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rbp", 0);
	mu_assert_null(s, "do not substitute one past the end of a variable");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rbp", 0x420);
	mu_assert_null(s, "do not substitute an unrelated address above the last variable");

	// sp-based access, needing sp tracking info

	RzAnalysisBlock *block = rz_analysis_create_block(analysis, 0x100, 0x10);
	rz_analysis_function_add_block(fcn, block);
	rz_analysis_block_unref(block);
	block->sp_entry = 0;
	block->ninstr = 4;
	rz_analysis_block_set_op_sp_delta(block, 0, 0);
	rz_analysis_block_set_op_offset(block, 1, 3);
	rz_analysis_block_set_op_sp_delta(block, 1, -0x20);
	rz_analysis_block_set_op_offset(block, 2, 5);
	rz_analysis_block_set_op_sp_delta(block, 2, -0x28);
	rz_analysis_block_set_op_offset(block, 3, 0xa);
	rz_analysis_block_set_op_sp_delta(block, 3, 0);

	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rsp", 0x10);
	mu_assert_streq_free(s, "var_10h", "expr from stack for sp");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rsp", 0x13);
	mu_assert_streq_free(s, "var_10h + 0x3", "expr from stack for sp with offset");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rsp", 0);
	mu_assert_null(s, "expr from stack for sp oob");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x10a, "rsp", 0x10);
	mu_assert_streq_free(s, "var_18h.a", "expr from stack for sp in struct");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x10a, "rsp", 0x13);
	mu_assert_streq_free(s, "var_18h + 0x3", "expr from stack for sp with offset");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x10a, "rsp", 0x14);
	mu_assert_streq_free(s, "var_18h.b", "expr from stack for sp in struct");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x10a, "rsp", 0);
	mu_assert_null(s, "expr from stack for sp oob");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rsp", 0x18);
	mu_assert_null(s, "do not substitute a gap between variables");

	// arbitrary reg accesses from explicit RzAnalysisVarAccesses

	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rax", 6);
	mu_assert_null(s, "expr from access");
	rz_analysis_var_set_access(a, "rax", 0x105, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, 6);
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rax", 6);
	mu_assert_streq_free(s, "var_10h", "expr from access");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rax", 5);
	mu_assert_null(s, "expr from access");
	s = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x105, "rbx", 6);
	mu_assert_null(s, "expr from access");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_var_is_arg() {
	RzCore *core = rz_core_new();
	RzAnalysis *analysis = core->analysis;
	rz_config_set(core->config, "analysis.arch", "x86");
	rz_analysis_set_bits(core->analysis, 64);
	rz_core_analysis_cc_init_by_path(core, TEST_BUILD_TYPES_DIR, NULL);

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "fcn", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	assert_sane(core->analysis);

	RzAnalysisVarStorage stor = { 0 };
	rz_analysis_var_storage_init_reg(&stor, "rdi");
	RzAnalysisVar *var = set_var_str(fcn, &stor, "int64_t", 8, "arg0");
	mu_assert_notnull(var, "create a var");
	mu_assert_true(rz_analysis_var_is_arg(var), "rz_analysis_var_is_arg based on call conversion rdi");

	rz_analysis_var_storage_init_reg(&stor, "r10");
	var = set_var_str(fcn, &stor, "int64_t", 8, "arg10");
	mu_assert_notnull(var, "create a var");
	mu_assert_false(rz_analysis_var_is_arg(var), "rz_analysis_var_is_arg based on call conversion r10");

	var = RZ_NEW0(RzAnalysisVar);
	var->kind = RZ_ANALYSIS_VAR_KIND_FORMAL_PARAMETER;
	mu_assert_true(rz_analysis_var_is_arg(var), "rz_analysis_var_is_arg based on var->kind");
	var->kind = RZ_ANALYSIS_VAR_KIND_VARIABLE;
	mu_assert_false(rz_analysis_var_is_arg(var), "rz_analysis_var_is_arg based on var->kind");
	free(var);

	rz_core_free(core);
	mu_end;
}

bool test_stack_access_width_and_sp() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "arm");
	rz_analysis_set_bits(analysis, 64);
	rz_type_db_init(analysis->typedb, TEST_BUILD_TYPES_DIR, NULL, 64, NULL);
	const struct {
		ut8 bytes[4];
		int width;
		bool store;
	} cases[] = {
		{ { 0xe0, 0x43, 0x00, 0x39 }, 1, true }, // strb w0, [sp, 0x10]
		{ { 0xe0, 0x23, 0x00, 0x79 }, 2, true }, // strh w0, [sp, 0x10]
		{ { 0xe0, 0x13, 0x00, 0xb9 }, 4, true }, // str w0, [sp, 0x10]
		{ { 0xe0, 0x0b, 0x00, 0xf9 }, 8, true }, // str x0, [sp, 0x10]
		{ { 0xe0, 0x43, 0x40, 0x39 }, 1, false }, // ldrb w0, [sp, 0x10]
		{ { 0xe0, 0x43, 0x80, 0x39 }, 1, false }, // ldrsb x0, [sp, 0x10]
		{ { 0xe0, 0x23, 0x40, 0x79 }, 2, false }, // ldrh w0, [sp, 0x10]
		{ { 0xe0, 0x23, 0x80, 0x79 }, 2, false }, // ldrsh x0, [sp, 0x10]
		{ { 0xe0, 0x13, 0x80, 0xb9 }, 4, false }, // ldrsw x0, [sp, 0x10]
		{ { 0xe0, 0x13, 0x40, 0xb9 }, 4, false }, // ldr w0, [sp, 0x10]
		{ { 0xe0, 0x0b, 0x40, 0xf9 }, 8, false }, // ldr x0, [sp, 0x10]
		{ { 0xe0, 0x03, 0x01, 0x78 }, 2, true }, // sturh w0, [sp, 0x10]
		{ { 0xe0, 0x03, 0x41, 0x78 }, 2, false }, // ldurh w0, [sp, 0x10]
		{ { 0xe0, 0x03, 0x81, 0x38 }, 1, false }, // ldursb x0, [sp, 0x10]
		{ { 0xe0, 0x03, 0x81, 0x78 }, 2, false }, // ldursh x0, [sp, 0x10]
		{ { 0xe0, 0x07, 0x02, 0x29 }, 4, true }, // stp w0, w1, [sp, 0x10]
		{ { 0xe0, 0x07, 0x01, 0xa9 }, 8, true }, // stp x0, x1, [sp, 0x10]
		{ { 0xe0, 0x87, 0x00, 0xad }, 16, true }, // stp q0, q1, [sp, 0x10]
		{ { 0xe0, 0x07, 0x80, 0x3d }, 16, true }, // str q0, [sp, 0x10]
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "fcn", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
		mu_assert_notnull(fcn, "create function");
		// The last visited block can have a different stack depth.
		fcn->stack = 0x80;
		RzAnalysisOp op;
		rz_analysis_op_init(&op);
		mu_assert_eq(rz_analysis_op(analysis, &op, 0x100, cases[i].bytes, 4,
				     RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_ESIL),
			4, "decode stack access");
		RzAnalysisValue *mem = cases[i].store ? op.dst : op.src[0];
		mu_assert_notnull(mem, "memory operand");
		mu_assert_eq(mem->type, RZ_ANALYSIS_VAL_MEM, "memory operand type");
		mu_assert_eq(mem->memref, cases[i].width, "memory element width");
		if (cases[i].store) {
			rz_analysis_op_fini(&op);
			rz_analysis_function_delete(fcn);
			continue;
		}
		rz_analysis_extract_vars(analysis, fcn, &op, -0x30);
		mu_assert_eq(rz_pvector_len(&fcn->vars), 1, "one recovered stack slot");
		RzAnalysisVar *var = rz_analysis_function_get_stack_var_at(fcn, -0x20);
		mu_assert_notnull(var, "use the instruction's stack pointer");
		if (cases[i].width <= 8) {
			mu_assert_eq(rz_analysis_var_size(analysis, var), cases[i].width * 8, "scalar access width");
		}
		RzAnalysisVarAccess *acc = rz_analysis_var_get_access_at(var, op.addr);
		mu_assert_notnull(acc, "record stack access");
		mu_assert_eq(acc->type, cases[i].store ? RZ_ANALYSIS_VAR_ACCESS_TYPE_WRITE : RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, "access direction");
		rz_analysis_op_fini(&op);
		rz_analysis_function_delete(fcn);
	}
	rz_analysis_free(analysis);
	mu_end;
}

bool test_stack_access_unknown_or_indexed() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 64);
	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "fcn", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	fcn->stack = 0x20;
	// mov eax, [rsp + 0x10]
	const ut8 load[] = { 0x8b, 0x44, 0x24, 0x10 };
	RzAnalysisOp op;
	rz_analysis_op_init(&op);
	rz_analysis_op(analysis, &op, 0x100, load, sizeof(load), RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_ESIL);
	rz_analysis_extract_vars(analysis, fcn, &op, RZ_STACK_ADDR_INVALID);
	mu_assert_eq(rz_pvector_len(&fcn->vars), 0, "unknown SP must not use a stale function stack");
	rz_analysis_extract_vars(analysis, fcn, &op, ST64_MAX);
	mu_assert_eq(rz_pvector_len(&fcn->vars), 0, "overflow is not a stack address");
	rz_analysis_op_fini(&op);
	// sub dword [rbp + rbx], 0x7fbf50b8: the immediate is not a stack displacement.
	const ut8 indexed[] = { 0x81, 0x6c, 0x1d, 0x00, 0xb8, 0x50, 0xbf, 0x7f };
	rz_analysis_op_init(&op);
	rz_analysis_op(analysis, &op, 0x104, indexed, sizeof(indexed), RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_ESIL);
	rz_analysis_extract_vars(analysis, fcn, &op, -0x20);
	mu_assert_eq(rz_pvector_len(&fcn->vars), 0, "indexed memory does not identify a fixed stack slot");
	rz_analysis_op_fini(&op);
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_extract_vars_stack_pointer(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 64);
	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "stack_vars", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function");
	fcn->stack = 0x100;
	RzAnalysisOp op = { 0 };
	// mov rax, [rsp + 8]
	const ut8 bytes[] = { 0x48, 0x8b, 0x44, 0x24, 0x08 };
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x100, bytes, sizeof(bytes), RZ_ANALYSIS_OP_MASK_VAL), sizeof(bytes), "decode stack load");
	rz_analysis_extract_vars(analysis, fcn, &op, -16);
	RzAnalysisVar *var = rz_analysis_function_get_stack_var_at(fcn, -8);
	mu_assert_notnull(var, "local uses the instruction's stack pointer");
	mu_assert_false(rz_analysis_var_is_arg(var), "local is not an argument");
	op.addr++;
	rz_analysis_extract_vars(analysis, fcn, &op, 0);
	var = rz_analysis_function_get_stack_var_at(fcn, 8);
	mu_assert_notnull(var, "genuine stack argument");
	mu_assert_true(rz_analysis_var_is_arg(var), "positive offset is an argument");
	op.addr++;
	rz_analysis_extract_vars(analysis, fcn, &op, RZ_STACK_ADDR_INVALID);
	rz_analysis_extract_vars(analysis, fcn, &op, ST64_MAX - 4);
	mu_assert_eq(rz_pvector_len(&fcn->vars), 2, "unknown and overflowing stack addresses create no variables");
	fcn->bp_frame = false;
	char *expr = rz_analysis_function_var_expr_for_reg_access_at(fcn, 0x110, "rbp", 8);
	mu_assert_null(expr, "repurposed frame pointer does not name a stack argument");
	rz_analysis_op_fini(&op);
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_arm_frame_pointer_vars(void) {
	const struct {
		const char *bytes;
		bool frame;
	} cases[] = {
		// mov fp, sp; accesses a local at fp - 4 and an argument at fp + 12.
		{ "00482de90db0a0e110d04de204000be50c009be510d08de20088bde8", true },
		// add fp, sp, 4; the same local and argument have different displacements.
		{ "00482de904b08de210d04de208000be508009be510d08de20088bde8", true },
		// ldr fp, [pc, 16]; fp addresses global data, while sp still addresses a local.
		{ "00482de910d04de20c008de510b09fe50c009be510d08de20088bde8", false },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_config_set(core->config, "asm.arch", "arm");
		rz_config_set_i(core->config, "asm.bits", 32);
		rz_config_set_b(core->config, "cfg.bigendian", false);
		mu_assert_true(rz_core_file_open_load(core, "malloc://64", 0, RZ_PERM_RWX, true), "file");
		rz_core_cmdf(core, "wx %s", cases[i].bytes);
		rz_core_cmd0(core, "af");
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0);
		mu_assert_notnull(fcn, "analyzed function");
		mu_assert_eq(fcn->bp_frame, cases[i].frame, "recognize frame setup and global-data loads");
		for (int pass = 0; pass < 2; pass++) {
			RzAnalysisVar *local = rz_analysis_function_get_stack_var_at(fcn, -12);
			mu_assert_notnull(local, "preserve stack local");
			mu_assert_false(rz_analysis_var_is_arg(local), "local classification");
			RzList *vars = rz_analysis_var_list(fcn, RZ_ANALYSIS_VAR_STORAGE_STACK);
			mu_assert_eq(rz_list_length(vars), cases[i].frame ? 2 : 1, "only real stack variables");
			rz_list_free(vars);
			if (cases[i].frame) {
				RzAnalysisVar *arg = rz_analysis_function_get_stack_var_at(fcn, 4);
				mu_assert_notnull(arg, "preserve stack argument");
				mu_assert_true(rz_analysis_var_is_arg(arg), "argument classification");
			}
			if (!pass) {
				rz_core_cmd0(core, "afva");
			}
		}
		if (!cases[i].frame) {
			RzAnalysisVar *local = rz_analysis_function_get_stack_var_at(fcn, -12);
			rz_analysis_var_set_access(local, "fp", 0x30, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, -12);
			rz_analysis_function_check_bp_use(fcn);
			mu_assert_null(rz_analysis_var_get_access_at(local, 0x30), "remove the invalid fp access");
			mu_assert_notnull(rz_analysis_var_get_access_at(local, 8), "retain the valid sp access");
			assert_sane(core->analysis);
		}
		rz_core_free(core);
	}
	mu_end;
}

static bool test_x86_stack_var_recovery(void) {
	const struct {
		const char *bytes;
		st64 locals[2];
		bool frame;
	} cases[] = {
		// Saving esp to [ebp - 8] must not change the frame base.
		{ "5589e583ec208965f88b45fc8b4508c9c3", { -12, -8 }, true },
		// Each branch accesses [esp + 4] after a different stack allocation.
		{ "83ec2085c074098b4c240483c420c39083ec108b54240483c430c3", { -44, -28 }, false },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_config_set(core->config, "asm.arch", "x86");
		rz_config_set_i(core->config, "asm.bits", 32);
		mu_assert_true(rz_core_file_open_load(core, "malloc://64", 0, RZ_PERM_RWX, true), "file");
		rz_core_cmdf(core, "wx %s", cases[i].bytes);
		rz_core_cmd0(core, "af");
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0);
		mu_assert_notnull(fcn, "analyzed function");
		for (int pass = 0; pass < 2; pass++) {
			for (size_t j = 0; j < RZ_ARRAY_SIZE(cases[i].locals); j++) {
				RzAnalysisVar *local = rz_analysis_function_get_stack_var_at(fcn, cases[i].locals[j]);
				mu_assert_notnull(local, "preserve stack local");
				mu_assert_false(rz_analysis_var_is_arg(local), "local classification");
			}
			if (cases[i].frame) {
				mu_assert_eq(fcn->bp_off, 4, "store through ebp preserves the frame base");
				RzAnalysisVar *arg = rz_analysis_function_get_stack_var_at(fcn, 4);
				mu_assert_notnull(arg, "preserve stack argument");
				mu_assert_true(rz_analysis_var_is_arg(arg), "argument classification");
			} else {
				RzList *vars = rz_analysis_var_list(fcn, RZ_ANALYSIS_VAR_STORAGE_STACK);
				mu_assert_eq(rz_list_length(vars), 2, "both branches contain locals only");
				rz_list_free(vars);
			}
			assert_sane(core->analysis);
			if (!pass) {
				rz_core_cmd0(core, "afva");
			}
		}
		rz_core_free(core);
	}
	mu_end;
}

static bool test_x86_chkstk_stack_delta(void) {
	// 1. x86-64 MSVC/MinGW/Rust prologue: push rdi; mov eax, 0x2000; call chkstk; sub rsp, rax; mov [rsp+0x40], ecx; add rsp, 0x2000; pop rdi; ret
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_config_set(core->config, "asm.arch", "x86");
		rz_config_set_i(core->config, "asm.bits", 64);
		mu_assert_true(rz_core_file_open_load(core, "malloc://128", 0, RZ_PERM_RWX, true), "file");
		// 0x00: 57 (push rdi)
		// 0x01: b8 00 20 00 00 (mov eax, 0x2000)
		// 0x06: e8 35 00 00 00 (call 0x40)
		// 0x0b: 48 29 c4 (sub rsp, rax)
		// 0x0e: 89 4c 24 40 (mov [rsp+0x40], ecx)
		// 0x12: 48 81 c4 00 20 00 00 (add rsp, 0x2000)
		// 0x19: 5f (pop rdi)
		// 0x1a: c3 (ret)
		rz_core_cmd0(core, "wx 57b800200000e8350000004829c4894c24404881c4002000005fc3 @ 0");
		rz_core_cmd0(core, "wx c3 @ 0x40");
		rz_core_cmd0(core, "af @ 0");
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0);
		mu_assert_notnull(fcn, "x64 chkstk function");
		mu_assert_eq(fcn->maxstack, 0x2008, "x64 chkstk maxstack");
		for (int pass = 0; pass < 2; pass++) {
			RzAnalysisVar *local = rz_analysis_function_get_stack_var_at(fcn, -0x1fc8);
			mu_assert_notnull(local, "x64 local var after chkstk");
			mu_assert_false(rz_analysis_var_is_arg(local), "x64 var is local not arg");
			mu_assert_null(rz_analysis_function_get_stack_var_at(fcn, 0x38), "no bogus positive arg");
			assert_sane(core->analysis);
			if (!pass) {
				rz_core_cmd0(core, "afva @ 0");
			}
		}
		RzAnalysisBlock *bb = rz_analysis_get_block_at(core->analysis, 0);
		mu_assert_notnull(bb, "entry bb");
		rz_analysis_block_analyze_ops(bb);
		mu_assert_eq(rz_analysis_block_get_sp_at(bb, 0x0e), -0x2008, "block analyze_ops tracks chkstk sp");
		rz_core_free(core);
	}

	// 2. x86-32 chkstk prologue: mov eax, 0x1000; call chkstk; sub esp, eax; mov [esp+0x20], ecx; add esp, 0x1000; ret
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_config_set(core->config, "asm.arch", "x86");
		rz_config_set_i(core->config, "asm.bits", 32);
		mu_assert_true(rz_core_file_open_load(core, "malloc://128", 0, RZ_PERM_RWX, true), "file");
		// 0x00: b8 00 10 00 00 (mov eax, 0x1000)
		// 0x05: e8 36 00 00 00 (call 0x40)
		// 0x0a: 29 c4 (sub esp, eax)
		// 0x0c: 89 4c 24 20 (mov [esp+0x20], ecx)
		// 0x10: 81 c4 00 10 00 00 (add esp, 0x1000)
		// 0x16: c3 (ret)
		rz_core_cmd0(core, "wx b800100000e83600000029c4894c242081c400100000c3 @ 0");
		rz_core_cmd0(core, "wx c3 @ 0x40");
		rz_core_cmd0(core, "af @ 0");
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0);
		mu_assert_notnull(fcn, "x86-32 chkstk function");
		mu_assert_eq(fcn->maxstack, 0x1000, "x86-32 chkstk maxstack");
		RzAnalysisVar *local = rz_analysis_function_get_stack_var_at(fcn, -0xfe0);
		mu_assert_notnull(local, "x86-32 local var after chkstk");
		mu_assert_false(rz_analysis_var_is_arg(local), "x86-32 var is local");
		rz_core_free(core);
	}

	// 3. Direct mov rax, 0x200; sub rsp, rax (no call) + negative guards (non-chkstk call clobber, small frame across call, overwritten reg)
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_config_set(core->config, "asm.arch", "x86");
		rz_config_set_i(core->config, "asm.bits", 64);
		mu_assert_true(rz_core_file_open_load(core, "malloc://256", 0, RZ_PERM_RWX, true), "file");
		// 3a. Direct mov eax, 0x200; sub rsp, rax; mov [rsp+0x10], ecx; ret
		rz_core_cmd0(core, "wx b8000200004829c4894c2410c3 @ 0");
		rz_core_cmd0(core, "af @ 0");
		RzAnalysisFunction *f_direct = rz_analysis_get_function_at(core->analysis, 0);
		mu_assert_notnull(f_direct, "direct sub rsp, rax fcn");
		mu_assert_eq(f_direct->maxstack, 0x200, "direct mov+sub maxstack");
		mu_assert_notnull(rz_analysis_function_get_stack_var_at(f_direct, -0x1f0), "direct local var");

		// 3b. Negative guards:
		//   mov eax, 0x2000; call 0x80; mov rbx, rax; sub rsp, rax (intervening mov cancels after_call)
		//   mov eax, 0x100; call 0x80; sub rsp, rax (frame < 0x1000 across call ignored)
		//   mov ecx, 0x2000; call 0x80; sub rsp, rcx (non-acc reg across call ignored)
		//   mov eax, 0x2000; xor eax, eax; sub rsp, rax (clobbered reg ignored)
		//   mov rax, 0x2000; mov eax, ecx; sub rsp, rax (32-bit clobber of 64-bit reg clears tracker)
		//   mov eax, 0x2000; call 0x80; call 0x80; sub rsp, rax (second call cancels after_call)
		//   mov eax, 0x20000000; sub rsp, rax (> 256 MiB cap ignored)
		rz_core_cmd0(core, "wx c3 @ 0xc0");
		rz_core_cmd0(
			core,
			"wx b800200000e8960000004889c34829c4" // mov eax, 0x2000; call 0xc0; mov rbx, rax; sub rsp, rax
			"b800010000e8860000004829c4" // mov eax, 0x100; call 0xc0; sub rsp, rax
			"b900200000e8790000004829cc" // mov ecx, 0x2000; call 0xc0; sub rsp, rcx
			"b80020000031c04829c4" // mov eax, 0x2000; xor eax, eax; sub rsp, rax
			"48c7c00020000089c84829c4" // mov rax, 0x2000; mov eax, ecx; sub rsp, rax
			"b800200000e854000000e84f0000004829c4" // mov eax, 0x2000; call 0xc0; call 0xc0; sub rsp, rax
			"b8000000204829c4" // mov eax, 0x20000000; sub rsp, rax
			"c3 @ 0x20");
		rz_core_cmd0(core, "af @ 0x20");
		RzAnalysisFunction *f_neg = rz_analysis_get_function_at(core->analysis, 0x20);
		mu_assert_notnull(f_neg, "negative guard fcn");
		mu_assert_eq(f_neg->maxstack, 0, "none of the guarded sequences should adjust sp");

		// 3c. 64-bit mov rax, 0x2000; call 0xc0; sub rsp, rax; ret
		rz_core_cmd0(core, "wx 48c7c000200000e8340000004829c4c3 @ 0x80");
		rz_core_cmd0(core, "af @ 0x80");
		RzAnalysisFunction *f_rax = rz_analysis_get_function_at(core->analysis, 0x80);
		mu_assert_notnull(f_rax, "64-bit mov rax chkstk fcn");
		mu_assert_eq(f_rax->maxstack, 0x2000, "64-bit mov rax chkstk maxstack");

		// Direct API edge cases: NULL track, RZ_STACK_ADDR_INVALID, and 16-bit x86
		RzAnalysisOp op = { 0 };
		rz_analysis_op_init(&op);
		op.stackop = RZ_ANALYSIS_STACK_INC;
		op.stackptr = 16;
		mu_assert_eq(rz_analysis_op_apply_sp_effect_tracked(core->analysis, &op, -8, NULL), -24, "null track inc");
		rz_analysis_op_fini(&op);

		rz_analysis_op_init(&op);
		const ut8 sub_rsp_rax[] = { 0x48, 0x29, 0xc4 };
		rz_analysis_op(core->analysis, &op, 0, sub_rsp_rax, sizeof(sub_rsp_rax), RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
		mu_assert_eq(rz_analysis_op_apply_sp_effect_tracked(core->analysis, &op, -8, NULL), -8, "null track non-stackop");
		RzAnalysisSpTrack sp_track = { .valid = true, .after_call = false, .val = 0x2000, .reg = "rax" };
		mu_assert_eq(rz_analysis_op_apply_sp_effect_tracked(core->analysis, &op, RZ_STACK_ADDR_INVALID, &sp_track), RZ_STACK_ADDR_INVALID, "invalid sp unchanged");
		rz_config_set_i(core->config, "asm.bits", 16);
		sp_track = (RzAnalysisSpTrack){ .valid = true, .after_call = false, .val = 0x2000, .reg = "rax" };
		mu_assert_eq(rz_analysis_op_apply_sp_effect_tracked(core->analysis, &op, -8, &sp_track), -8, "16-bit x86 ignored");
		rz_analysis_op_fini(&op);
		rz_core_free(core);
	}
	mu_end;
}

typedef enum {
	TAKEOVER_STACK_KNOWN,
	TAKEOVER_STACK_UNKNOWN_SUCCESSOR,
	TAKEOVER_STACK_UNKNOWN_ENTRY,
} TakeoverStack;

static bool test_x86_takeover_stack_vars(void) {
	// fcn.0000000a falls through into fcn.0000000f, which takes over its blocks
	// when the call at 5 is analyzed after it.
	// 0x00: e8 05 00 00 00 (call 0xa)
	// 0x05: e8 05 00 00 00 (call 0xf)
	// 0x0a: 56 (push esi)
	// 0x0b: 85 c0 (test eax, eax)
	// 0x0d: 75 1a (jne 0x29)
	// 0x0f: 55 (push ebp)
	// 0x10: 89 e5 (mov ebp, esp)
	// 0x12: 8b 45 0c (mov eax, [ebp + 0xc])  0xa: arg_4h, 0xf: arg_8h
	// 0x15: 8b 4d 04 (mov ecx, [ebp + 4])    0xa: var_4h, 0xf: the return address
	// 0x18: 89 45 fc (mov [ebp - 4], eax)    0xa: var_ch, 0xf: var_8h
	// 0x1b: 85 c0 (test eax, eax)
	// 0x1d: 74 04 (je 0x23)
	// 0x1f: 8b 44 24 0c (mov eax, [esp + 0xc])  0xa: arg_4h, 0xf: arg_8h
	// 0x23: 8b 54 24 10 (mov edx, [esp + 0x10]) 0xa: arg_8h, 0xf: arg_ch
	// 0x27: 5d (pop ebp)
	// 0x28: c3 (ret)
	// 0x29: 5e (pop esi)
	// 0x2a: c3 (ret)
	const char *bytes = "e805000000e8050000005685c0751a5589e58b450c8b4d048945fc85c074048b44240c8b5424105dc35ec3";
	const TakeoverStack modes[] = { TAKEOVER_STACK_KNOWN, TAKEOVER_STACK_UNKNOWN_SUCCESSOR, TAKEOVER_STACK_UNKNOWN_ENTRY };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(modes); i++) {
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_config_set(core->config, "asm.arch", "x86");
		rz_config_set_i(core->config, "asm.bits", 32);
		mu_assert_true(rz_core_file_open_load(core, "malloc://64", 0, RZ_PERM_RWX, true), "file");
		rz_core_cmdf(core, "wx %s", bytes);
		rz_core_cmd0(core, "af @ 0xa");
		RzAnalysisFunction *other = rz_analysis_get_function_at(core->analysis, 0xa);
		mu_assert_notnull(other, "function taken over");
		RzAnalysisVar *var = rz_analysis_function_get_stack_var_at(other, 4);
		mu_assert_notnull(var, "argument of the function taken over");
		mu_assert_streq(var->name, "arg_4h", "name of the argument of the function taken over");
		mu_assert_true(rz_analysis_var_rename(var, "myarg", false), "rename the argument");
		mu_assert_notnull(rz_analysis_function_get_stack_var_at(other, -4), "var_4h of the function taken over");

		RzAnalysisBlock *block = NULL;
		if (modes[i] == TAKEOVER_STACK_UNKNOWN_SUCCESSOR) {
			block = rz_analysis_get_block_at(core->analysis, 0x23);
		} else if (modes[i] == TAKEOVER_STACK_UNKNOWN_ENTRY) {
			block = rz_analysis_get_block_at(core->analysis, 0xf);
		}
		if (block) {
			block->sp_entry = RZ_STACK_ADDR_INVALID;
		}

		rz_config_set_b(core->config, "analysis.calls", true);
		rz_core_cmd0(core, "af @ 0");
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0xf);
		mu_assert_notnull(fcn, "function taking over");
		mu_assert_eq(rz_pvector_len(&other->vars), 0, "all the variables are taken over");
		mu_assert_null(rz_analysis_function_get_stack_var_at(fcn, 0), "no variable at the return address");
		mu_assert_null(rz_analysis_function_get_stack_var_at(fcn, RZ_STACK_ADDR_INVALID), "no variable at an unknown offset");
		var = rz_analysis_function_get_var_byname(fcn, "myarg");
		mu_assert_notnull(var, "the name from the user is kept");

		// the stack of the first block is the one at the entry of the function, even when it is unknown in the other one
		mu_assert_eq(fcn->bp_off, 4, "frame pointer of the blocks taken over");
		mu_assert_eq(var->storage.stack_off, 8, "offset of the argument renamed by the user");
		var = rz_analysis_function_get_stack_var_at(fcn, -8);
		mu_assert_notnull(var, "local variable taken over");
		mu_assert_streq(var->name, "var_8h", "the name from rizin follows the offset");
		block = rz_analysis_get_block_at(core->analysis, 0xf);
		mu_assert_notnull(block, "first block");
		mu_assert_eq(block->sp_entry, 0, "stack of the first block");
		block = rz_analysis_get_block_at(core->analysis, 0x23);
		mu_assert_notnull(block, "successor block");
		var = rz_analysis_function_get_stack_var_at(fcn, 0xc);
		if (modes[i] == TAKEOVER_STACK_KNOWN) {
			mu_assert_eq(block->sp_entry, -4, "stack of the successor block");
			mu_assert_notnull(var, "argument accessed by the stack pointer");
			mu_assert_streq(var->name, "arg_ch", "name of the argument accessed by the stack pointer");
		} else {
			mu_assert_eq(block->sp_entry, RZ_STACK_ADDR_INVALID, "the stack of the successor block stays unknown");
			mu_assert_null(var, "no variable from an unknown stack pointer");
		}
		if (modes[i] == TAKEOVER_STACK_UNKNOWN_ENTRY) {
			block = rz_analysis_get_block_at(core->analysis, 0x1f);
			mu_assert_notnull(block, "other successor block");
			mu_assert_eq(block->sp_entry, RZ_STACK_ADDR_INVALID, "the stack after the first block stays unknown");
		}
		assert_sane(core->analysis);
		rz_core_free(core);
	}
	mu_end;
}

static bool test_x86_takeover_same_fcn_var_overlap(void) {
	// Regression test for block takeover when a successor block is already attached to our_fcn:
	// 1. Shifting a non-atomic stack var's offset triggers rz_analysis_var_resolve_overlaps(),
	//    which can delete other_var (and invalidate its access pointer) inside set_var().
	// 2. Keeping a var at an unchanged offset (our_var == other_var) must not remove its access.
	// Build the CFG manually so future analysis changes cannot silently make the test ineffective.
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 32);
	mu_assert_true(rz_core_file_open_load(core, "malloc://64", 0, RZ_PERM_RWX, true), "file");

	// Write `push ebp; mov ebp, esp` at 0x10 so block_update_bp_off() sets fcn->bp_off = 4.
	const ut8 prologue[] = { 0x55, 0x89, 0xe5 };
	mu_assert_true(rz_io_write_at(core->io, 0x10, prologue, sizeof(prologue)), "write prologue");

	RzAnalysisFunction *other = rz_analysis_create_function(core->analysis, "other", 0x0, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(other, "other function");
	RzAnalysisBlock *bb_other = rz_analysis_create_block(core->analysis, 0x0, 0x10);
	mu_assert_notnull(bb_other, "other entry block");
	bb_other->jump = 0x10;
	rz_analysis_function_add_block(other, bb_other);
	rz_analysis_block_unref(bb_other);

	RzAnalysisBlock *bb_start = rz_analysis_create_block(core->analysis, 0x10, sizeof(prologue));
	mu_assert_notnull(bb_start, "takeover start block");
	bb_start->ninstr = 2;
	rz_analysis_block_set_op_offset(bb_start, 0, 0);
	rz_analysis_block_set_op_offset(bb_start, 1, 1);
	rz_analysis_block_set_op_sp_delta(bb_start, 0, -4);
	rz_analysis_block_set_op_sp_delta(bb_start, 1, -4);
	bb_start->sp_entry = -4;
	bb_start->jump = 0x20;
	rz_analysis_function_add_block(other, bb_start);
	rz_analysis_block_unref(bb_start);

	RzAnalysisBlock *bb_succ = rz_analysis_create_block(core->analysis, 0x20, 4);
	mu_assert_notnull(bb_succ, "successor block");
	bb_succ->ninstr = 1;
	rz_analysis_block_set_op_offset(bb_succ, 0, 0);
	rz_analysis_block_set_op_sp_delta(bb_succ, 0, 0);
	bb_succ->sp_entry = -8;
	rz_analysis_function_add_block(other, bb_succ);

	// fcn starts at 0x10 (not yet owning bb_start) and already shares bb_succ with other.
	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "fcn.00000010", 0x10, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "taking-over function");
	rz_analysis_function_add_block(fcn, bb_succ);
	rz_analysis_block_unref(bb_succ);

	// Non-atomic stack var at -0x8 with an ebp access at reg_addend = -0x8.
	// Once takeover discovers fcn->bp_off == 4, takeover_stack_off() shifts it to -0xc,
	// so the 8-byte array at [-0xc, -0x4) overlaps and deletes the old var at -0x8.
	RzAnalysisVarStorage stor_overlap = {
		.type = RZ_ANALYSIS_VAR_STORAGE_STACK,
		.stack_off = -0x8,
	};
	RzAnalysisVar *overlap = set_var_str(fcn, &stor_overlap, "uint8_t[8]", 8, "var_8h");
	mu_assert_notnull(overlap, "overlap var");
	rz_analysis_var_set_access(overlap, "ebp", 0x20, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, -0x8);

	// Stack var at -0x20 whose sp-relative offset stays -0x20 (our_var == other_var):
	// stack_diff = 0 - (-4) = +4, so bb_succ sp_entry becomes -8 + 4 = -4, and -4 + (-0x1c) = -0x20.
	RzAnalysisVarStorage stor_keep = {
		.type = RZ_ANALYSIS_VAR_STORAGE_STACK,
		.stack_off = -0x20,
	};
	RzAnalysisVar *keep = set_var_str(fcn, &stor_keep, "int32_t", 4, "keep_var");
	mu_assert_notnull(keep, "keep var");
	rz_analysis_var_set_access(keep, "esp", 0x20, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, -0x1c);

	rz_analysis_fcn(core->analysis, fcn, 0x10, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL);

	mu_assert_eq(fcn->bp_off, 4, "takeover updated fcn->bp_off");
	mu_assert_true(rz_list_contains(bb_start->fcns, fcn), "fcn owns start block");
	mu_assert_false(rz_list_contains(bb_start->fcns, other), "other lost start block");
	mu_assert_true(rz_list_contains(bb_succ->fcns, fcn), "fcn owns successor block");
	mu_assert_false(rz_list_contains(bb_succ->fcns, other), "other lost successor block");
	RzAnalysisVar *moved = rz_analysis_function_get_stack_var_at(fcn, -0xc);
	mu_assert_notnull(moved, "shifted overlap var created at -0xc");
	mu_assert_notnull(rz_analysis_var_get_access_at(moved, 0x20), "shifted var kept its access");
	RzAnalysisVar *kept = rz_analysis_function_get_var_byname(fcn, "keep_var");
	mu_assert_notnull(kept, "unchanged var not deleted when our_var == other_var");
	mu_assert_notnull(rz_analysis_var_get_access_at(kept, 0x20), "unchanged var kept its access");
	assert_sane(core->analysis);
	rz_core_free(core);
	mu_end;
}

static bool write_bytes(RzCore *core, ut64 addr, const ut8 *buf, int len) {
	if (!rz_io_write_at(core->io, addr, buf, len)) {
		return false;
	}
	rz_core_block_read(core);
	return true;
}

static bool test_golang_morestack_and_spill_vars(void) {
	// 1. Go ABIInternal x86-64 function with prologue stack check, body spill of rbx to stack+0x10,
	//    test rax, rax, reload of rbx, and cold morestack tail spilling rax/rbx/rcx/rdi to stack+0x8..0x20.
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_config_set(core->config, "asm.arch", "x86");
		rz_config_set_i(core->config, "asm.bits", 64);
		mu_assert_true(rz_core_file_open_load(core, "malloc://256", 0, RZ_PERM_RWX, true), "file");
		rz_core_analysis_cc_init_by_path(core, TEST_BUILD_TYPES_DIR, NULL);
		rz_config_set(core->config, "analysis.cc", "golang");
		static const ut8 code1[] = {
			0x49, 0x3b, 0x66, 0x10, 0x76, 0x20, 0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20,
			0x48, 0x89, 0x5c, 0x24, 0x38, 0x48, 0x85, 0xc0, 0x74, 0x08, 0x48, 0x8b, 0x00, 0x48,
			0x8b, 0x5c, 0x24, 0x38, 0x48, 0x83, 0xc4, 0x20, 0x5d, 0xc3,
			0x48, 0x89, 0x44, 0x24, 0x08, 0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x4c, 0x24,
			0x18, 0x48, 0x89, 0x7c, 0x24, 0x20, 0xe8, 0x21, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x44,
			0x24, 0x08, 0x48, 0x8b, 0x5c, 0x24, 0x10, 0x48, 0x8b, 0x4c, 0x24, 0x18, 0x48, 0x8b,
			0x7c, 0x24, 0x20, 0xeb, 0xab
		};
		static const ut8 ret_op[] = { 0xc3 };
		mu_assert_true(write_bytes(core, 0, code1, sizeof(code1)), "write code1");
		mu_assert_true(write_bytes(core, 0x60, ret_op, sizeof(ret_op)), "write morestack ret");
		rz_flag_set(core->flags, "sym.go.runtime.morestack_noctxt", 0x60, 1);
		mu_assert_true(rz_core_analysis_function_add(core, NULL, 0, false), "analyze fcn1");
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0);
		mu_assert_notnull(fcn, "go abiinternal function");
		mu_assert_streq(fcn->cc, "golang", "golang cc");

		RzAnalysisBlock *entry_bb = rz_analysis_get_block_at(core->analysis, 0);
		RzAnalysisBlock *tail_bb = rz_analysis_get_block_at(core->analysis, 0x26);
		mu_assert_notnull(entry_bb, "entry block");
		mu_assert_notnull(tail_bb, "morestack tail block");
		mu_assert_false(rz_analysis_block_is_golang_morestack(fcn, entry_bb), "entry is not morestack");
		mu_assert_true(rz_analysis_block_is_golang_morestack(fcn, tail_bb), "tail is morestack");

		for (int pass = 0; pass < 2; pass++) {
			// Register args must be recovered from body uses, not morestack-only spills.
			RzAnalysisVar *arg1 = rz_analysis_function_get_reg_var_at(fcn, "rax");
			RzAnalysisVar *arg2 = rz_analysis_function_get_reg_var_at(fcn, "rbx");
			mu_assert_notnull(arg1, "arg1 @ rax recovered");
			mu_assert_notnull(arg2, "arg2 @ rbx recovered");
			mu_assert_true(rz_analysis_var_is_arg(arg1), "rax is arg");
			mu_assert_true(rz_analysis_var_is_arg(arg2), "rbx is arg");
			mu_assert_notnull(rz_analysis_var_get_access_at(arg1, 0x13), "test rax, rax records arg1 read");
			mu_assert_notnull(rz_analysis_var_get_access_at(arg2, 0x0e), "body spill records arg2 read");
			mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_VARTYPE, 0x13), "arg1", "vartype on test rax, rax");
			mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_VARTYPE, 0x26), "no vartype in morestack tail");
			mu_assert_null(rz_analysis_function_get_reg_var_at(fcn, "rcx"), "morestack-only rcx not created");
			mu_assert_null(rz_analysis_function_get_reg_var_at(fcn, "rdi"), "morestack-only rdi not created");

			// Morestack-only stack spill slots must not exist; body spill slot must be a local var.
			mu_assert_null(rz_analysis_function_get_stack_var_at(fcn, 0x08), "no morestack-only arg_8h");
			mu_assert_null(rz_analysis_function_get_stack_var_at(fcn, 0x18), "no morestack-only arg_18h");
			mu_assert_null(rz_analysis_function_get_stack_var_at(fcn, 0x20), "no morestack-only arg_20h");
			RzAnalysisVar *spill = rz_analysis_function_get_stack_var_at(fcn, 0x10);
			mu_assert_notnull(spill, "body spill slot exists as local var");
			mu_assert_false(rz_analysis_var_is_arg(spill), "body spill slot is local var, not arg");
			mu_assert_streq(spill->name, "var_s10h", "body spill slot uses var_s prefix");
			mu_assert_null(rz_analysis_var_get_access_at(spill, 0x2b), "no access recorded from morestack tail");
			mu_assert_eq(rz_analysis_arg_count(fcn), 2, "exact 2 register args");
			assert_sane(core->analysis);
			if (!pass) {
				rz_analysis_function_delete_all_vars(fcn);
				rz_core_recover_vars(core, fcn, false);
			}
		}
		rz_core_free(core);
	}

	// 2. Go ABIInternal with self (r14), all 9 integer register args (rax..r11),
	//    1 genuine read-only stack arg (stack+0x8), and 1 body write-first spill slot (stack+0x10).
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_config_set(core->config, "asm.arch", "x86");
		rz_config_set_i(core->config, "asm.bits", 64);
		mu_assert_true(rz_core_file_open_load(core, "malloc://256", 0, RZ_PERM_RWX, true), "file");
		rz_core_analysis_cc_init_by_path(core, TEST_BUILD_TYPES_DIR, NULL);
		rz_config_set(core->config, "analysis.cc", "golang");
		static const ut8 code2[] = {
			0x49, 0x3b, 0x66, 0x10, 0x76, 0x4a, 0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20,
			0x48, 0x89, 0x5c, 0x24, 0x38, 0x48, 0x01, 0xd8, 0x48, 0x01, 0xc8, 0x48, 0x01, 0xf8,
			0x48, 0x01, 0xf0, 0x4c, 0x01, 0xc0, 0x4c, 0x01, 0xc8, 0x4c, 0x01, 0xd0, 0x4c, 0x01,
			0xd8, 0x48, 0x03, 0x44, 0x24, 0x30, 0x48, 0x83, 0xc4, 0x20, 0x5d, 0xc3
		};
		static const ut8 tail2[] = { 0xe8, 0x0b, 0x00, 0x00, 0x00, 0xeb, 0xa9 };
		static const ut8 ret_op[] = { 0xc3 };
		mu_assert_true(write_bytes(core, 0, code2, sizeof(code2)), "write code2");
		mu_assert_true(write_bytes(core, 0x50, tail2, sizeof(tail2)), "write tail2");
		mu_assert_true(write_bytes(core, 0x60, ret_op, sizeof(ret_op)), "write ret2");
		mu_assert_true(rz_core_analysis_function_add(core, NULL, 0, false), "analyze fcn2");
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0);
		mu_assert_notnull(fcn, "9-arg go function");
		mu_assert_notnull(rz_analysis_function_get_reg_var_at(fcn, "r14"), "self @ r14 present");
		mu_assert_notnull(rz_analysis_function_get_reg_var_at(fcn, "r11"), "arg9 @ r11 not dropped by self");
		RzAnalysisVar *stack_arg = rz_analysis_function_get_stack_var_at(fcn, 0x08);
		mu_assert_notnull(stack_arg, "genuine stack arg at +0x8");
		mu_assert_true(rz_analysis_var_is_arg(stack_arg), "read-first positive slot is stack arg");
		RzAnalysisVar *spill = rz_analysis_function_get_stack_var_at(fcn, 0x10);
		mu_assert_notnull(spill, "body spill slot at +0x10");
		mu_assert_false(rz_analysis_var_is_arg(spill), "write-first positive slot is local spill var");
		mu_assert_eq(rz_analysis_arg_count(fcn), 10, "9 reg args + 1 stack arg");
		assert_sane(core->analysis);
		rz_core_free(core);
	}

	// 3. Go ABIInternal indirect call (`call rcx`) clobbers argument registers so post-call
	//    return values in rbx are not misclassified as incoming arg2.
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_config_set(core->config, "asm.arch", "x86");
		rz_config_set_i(core->config, "asm.bits", 64);
		mu_assert_true(rz_core_file_open_load(core, "malloc://64", 0, RZ_PERM_RWX, true), "file");
		rz_core_analysis_cc_init_by_path(core, TEST_BUILD_TYPES_DIR, NULL);
		rz_config_set(core->config, "analysis.cc", "golang");
		// push rbp; mov rbp, rsp; sub rsp, 0x10; mov rcx, [rax]; call rcx; mov r9, rbx; add rsp, 0x10; pop rbp; ret
		static const ut8 code3[] = {
			0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x48, 0x8b, 0x08, 0xff, 0xd1,
			0x49, 0x89, 0xd9, 0x48, 0x83, 0xc4, 0x10, 0x5d, 0xc3
		};
		mu_assert_true(write_bytes(core, 0, code3, sizeof(code3)), "write code3");
		mu_assert_true(rz_core_analysis_function_add(core, NULL, 0, false), "analyze fcn3");
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0);
		mu_assert_notnull(fcn, "indirect call go function");
		mu_assert_notnull(rz_analysis_function_get_reg_var_at(fcn, "rax"), "arg1 @ rax");
		mu_assert_null(rz_analysis_function_get_reg_var_at(fcn, "rbx"), "post-ucall rbx not arg2");
		rz_core_free(core);
	}

	// 4. Negative tests: plain C (amd64 & cdecl) and golang_abi0 must keep normal stack args
	//    and non-morestack calls must not be classified as Go morestack blocks.
	{
		// 4a. Plain C amd64 writing then reading [rbp + 0x10] (stack + 0x8) stays arg_8h.
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_config_set(core->config, "asm.arch", "x86");
		rz_config_set_i(core->config, "asm.bits", 64);
		mu_assert_true(rz_core_file_open_load(core, "malloc://128", 0, RZ_PERM_RWX, true), "file");
		rz_core_analysis_cc_init_by_path(core, TEST_BUILD_TYPES_DIR, NULL);
		rz_config_set(core->config, "analysis.cc", "amd64");
		static const ut8 code4a[] = {
			0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0x10, 0x48, 0x8b, 0x45, 0x10, 0x5d, 0xc3
		};
		mu_assert_true(write_bytes(core, 0, code4a, sizeof(code4a)), "write code4a");
		mu_assert_true(rz_core_analysis_function_add(core, NULL, 0, false), "analyze fcn4a");
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0);
		mu_assert_notnull(fcn, "amd64 c function");
		RzAnalysisVar *arg = rz_analysis_function_get_stack_var_at(fcn, 0x08);
		mu_assert_notnull(arg, "amd64 stack arg at +0x8");
		mu_assert_true(rz_analysis_var_is_arg(arg), "amd64 write-then-read stack slot remains arg");
		mu_assert_streq(arg->name, "arg_8h", "amd64 stack arg keeps arg_8h name");

		// 4b. Non-Go function with call + jmp fcn->addr is not a Go morestack block.
		static const ut8 code4b[] = {
			0x85, 0xff, 0x74, 0x01, 0xc3, 0xe8, 0x06, 0x00, 0x00, 0x00, 0xeb, 0xf4
		};
		static const ut8 ret_op[] = { 0xc3 };
		mu_assert_true(write_bytes(core, 0x30, code4b, sizeof(code4b)), "write code4b");
		mu_assert_true(write_bytes(core, 0x40, ret_op, sizeof(ret_op)), "write ret4b");
		mu_assert_true(rz_core_analysis_function_add(core, NULL, 0x30, false), "analyze fcn4b");
		RzAnalysisFunction *c_tail = rz_analysis_get_function_at(core->analysis, 0x30);
		mu_assert_notnull(c_tail, "amd64 tail function");
		RzAnalysisBlock *c_tail_bb = rz_analysis_get_block_at(core->analysis, 0x35);
		mu_assert_notnull(c_tail_bb, "amd64 tail block");
		mu_assert_false(rz_analysis_block_is_golang_morestack(c_tail, c_tail_bb), "non-Go cc never matches morestack");

		// 4c. Go function whose tail block calls a named non-morestack symbol is rejected.
		rz_flag_set(core->flags, "sym.go.fmt.Println", 0x40, 1);
		rz_analysis_function_set_cc(core->analysis, c_tail, "golang");
		mu_assert_false(rz_analysis_block_is_golang_morestack(c_tail, c_tail_bb), "named non-morestack callee rejected");

		// 4d. golang_abi0 stack-only ABI keeps positive stack writes as stack args.
		rz_config_set(core->config, "analysis.cc", "golang_abi0");
		static const ut8 code4d[] = {
			0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x45, 0x10, 0x48, 0x8b, 0x45, 0x10, 0x5d, 0xc3
		};
		mu_assert_true(write_bytes(core, 0x50, code4d, sizeof(code4d)), "write code4d");
		mu_assert_true(rz_core_analysis_function_add(core, NULL, 0x50, false), "analyze fcn4d");
		RzAnalysisFunction *abi0 = rz_analysis_get_function_at(core->analysis, 0x50);
		mu_assert_notnull(abi0, "golang_abi0 function");
		RzAnalysisVar *abi0_arg = rz_analysis_function_get_stack_var_at(abi0, 0x08);
		mu_assert_notnull(abi0_arg, "golang_abi0 stack slot");
		mu_assert_true(rz_analysis_var_is_arg(abi0_arg), "golang_abi0 positive slot stays arg");

		// 4e. Win64 (ms) 5th stack arg at [rsp + 0x28] (above 0x20 shadow store + ret addr) stays arg.
		rz_config_set(core->config, "analysis.cc", "ms");
		// mov [rsp + 0x28], rcx; mov rax, [rsp + 0x28]; ret
		static const ut8 code4e[] = {
			0x48, 0x89, 0x4c, 0x24, 0x28, 0x48, 0x8b, 0x44, 0x24, 0x28, 0xc3
		};
		mu_assert_true(write_bytes(core, 0x60, code4e, sizeof(code4e)), "write code4e");
		mu_assert_true(rz_core_analysis_function_add(core, NULL, 0x60, false), "analyze fcn4e");
		RzAnalysisFunction *ms_fcn = rz_analysis_get_function_at(core->analysis, 0x60);
		mu_assert_notnull(ms_fcn, "ms x64 function");
		RzAnalysisVar *ms_arg = rz_analysis_function_get_stack_var_at(ms_fcn, 0x28);
		mu_assert_notnull(ms_arg, "ms 5th stack arg at +0x28");
		mu_assert_true(rz_analysis_var_is_arg(ms_arg), "ms +0x28 remains stack arg");
		rz_core_free(core);

		// 4f. Plain x86-32 cdecl stack arg at [esp + 8] / [ebp + 8] stays arg.
		RzCore *core32 = rz_core_new();
		mu_assert_notnull(core32, "core32");
		rz_config_set(core32->config, "asm.arch", "x86");
		rz_config_set_i(core32->config, "asm.bits", 32);
		mu_assert_true(rz_core_file_open_load(core32, "malloc://64", 0, RZ_PERM_RWX, true), "file32");
		rz_core_analysis_cc_init_by_path(core32, TEST_BUILD_TYPES_DIR, NULL);
		rz_config_set(core32->config, "analysis.cc", "cdecl");
		// push ebp; mov ebp, esp; mov [ebp + 8], eax; mov eax, [ebp + 8]; pop ebp; ret
		static const ut8 code4f[] = {
			0x55, 0x89, 0xe5, 0x89, 0x45, 0x08, 0x8b, 0x45, 0x08, 0x5d, 0xc3
		};
		mu_assert_true(write_bytes(core32, 0x10, code4f, sizeof(code4f)), "write code4f");
		mu_assert_true(rz_core_analysis_function_add(core32, NULL, 0x10, false), "analyze fcn4f");
		RzAnalysisFunction *cdecl_fcn = rz_analysis_get_function_at(core32->analysis, 0x10);
		mu_assert_notnull(cdecl_fcn, "cdecl function");
		RzAnalysisVar *cdecl_arg = rz_analysis_function_get_stack_var_at(cdecl_fcn, 0x04);
		mu_assert_notnull(cdecl_arg, "cdecl stack arg at +0x4");
		mu_assert_true(rz_analysis_var_is_arg(cdecl_arg), "cdecl +0x4 remains stack arg");
		rz_core_free(core32);
	}

	// 5. DWARF variable in selfreg (r14) is preserved untouched across repeated uses.
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_config_set(core->config, "asm.arch", "x86");
		rz_config_set_i(core->config, "asm.bits", 64);
		mu_assert_true(rz_core_file_open_load(core, "malloc://64", 0, RZ_PERM_RWX, true), "file");
		rz_core_analysis_cc_init_by_path(core, TEST_BUILD_TYPES_DIR, NULL);
		rz_config_set(core->config, "analysis.cc", "golang");
		// mov rax, [r14 + 0x10]; mov rbx, [r14 + 0x18]; ret
		static const ut8 code5[] = {
			0x49, 0x8b, 0x46, 0x10, 0x49, 0x8b, 0x5e, 0x18, 0xc3
		};
		mu_assert_true(write_bytes(core, 0, code5, sizeof(code5)), "write code5");
		RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.go.dwarf_self", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
		mu_assert_notnull(fcn, "dwarf self fcn");
		rz_analysis_function_set_cc(core->analysis, fcn, "golang");
		RzAnalysisVar *dw_var = rz_analysis_var_new();
		mu_assert_notnull(dw_var, "dwarf var");
		dw_var->fcn = fcn;
		dw_var->name = rz_str_dup("g_dwarf");
		dw_var->type = rz_type_parse_string_single(core->analysis->typedb->parser, "void *", NULL);
		dw_var->origin.kind = RZ_ANALYSIS_VAR_ORIGIN_DWARF;
		rz_analysis_var_storage_init_reg(&dw_var->storage, "r14");
		mu_assert_notnull(rz_analysis_function_add_var(fcn, dw_var), "add dwarf var");

		int reg_set[16] = { 0 };
		int count = 0;
		for (ut64 off = 0; off < 8; off += 4) {
			RzAnalysisOp op = { 0 };
			rz_analysis_op_init(&op);
			mu_assert_true(rz_analysis_op(core->analysis, &op, off, code5 + off, 4, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL) > 0, "decode r14 op");
			rz_analysis_extract_rarg(core->analysis, &op, fcn, reg_set, &count);
			rz_analysis_op_fini(&op);
		}
		RzAnalysisVar *kept = rz_analysis_function_get_reg_var_at(fcn, "r14");
		mu_assert_ptreq(kept, dw_var, "dwarf var at r14 preserved");
		mu_assert_streq(kept->name, "g_dwarf", "dwarf var name preserved");
		mu_assert_eq(rz_vector_len(&kept->accesses), 0, "no synthetic accesses added to dwarf selfreg var");
		mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_VARTYPE, 0), "no vartype on first dwarf selfreg use");
		mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_VARTYPE, 4), "no vartype on second dwarf selfreg use");
		rz_core_free(core);
	}

	mu_end;
}

static bool test_golang_type_match_stack_args(void) {
	// 1. x86-64 Go callee with non-zero bp_off (push rbp; mov rbp, rsp) and stack arg at +0x8:
	//    caller writes a typed local var to [rsp + 0] before `call callee`.
	//    type_match must match stack_off - 8 == 0 and retype callee's arg directly despite bp_off == 8.
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_config_set(core->config, "asm.arch", "x86");
		rz_config_set_i(core->config, "asm.bits", 64);
		mu_assert_true(rz_core_file_open_load(core, "malloc://256", 0, RZ_PERM_RWX, true), "file");
		rz_core_analysis_cc_init_by_path(core, TEST_BUILD_TYPES_DIR, NULL);
		rz_config_set(core->config, "analysis.cc", "golang");

		// Callee @ 0x40: push rbp; mov rbp, rsp; mov rax, [rsp + 0x10]; pop rbp; ret
		static const ut8 callee_x64[] = {
			0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x44, 0x24, 0x10, 0x5d, 0xc3
		};
		// Caller @ 0x00:
		//   0x00: push rbp; mov rbp, rsp; sub rsp, 0x10   (8 bytes)
		//   0x08: mov rax, [rbp - 8]                      (4 bytes -> var at stack_off = -0x10)
		//   0x0c: mov [rsp], rax                          (4 bytes -> store at sp + 0)
		//   0x10: call 0x40                               (5 bytes -> rel32 = 0x2b)
		//   0x15: add rsp, 0x10; pop rbp; ret             (6 bytes)
		static const ut8 caller_x64[] = {
			0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10,
			0x48, 0x8b, 0x45, 0xf8,
			0x48, 0x89, 0x04, 0x24,
			0xe8, 0x2b, 0x00, 0x00, 0x00,
			0x48, 0x83, 0xc4, 0x10, 0x5d, 0xc3
		};
		mu_assert_true(write_bytes(core, 0x40, callee_x64, sizeof(callee_x64)), "write x64 callee");
		mu_assert_true(write_bytes(core, 0x00, caller_x64, sizeof(caller_x64)), "write x64 caller");
		mu_assert_true(rz_core_analysis_function_add(core, "sym.go.callee", 0x40, false), "analyze x64 callee");
		mu_assert_true(rz_core_analysis_function_add(core, "sym.go.caller", 0x00, false), "analyze x64 caller");

		RzAnalysisFunction *callee = rz_analysis_get_function_at(core->analysis, 0x40);
		RzAnalysisFunction *caller = rz_analysis_get_function_at(core->analysis, 0x00);
		mu_assert_notnull(callee, "x64 callee");
		mu_assert_notnull(caller, "x64 caller");
		mu_assert_eq(callee->bp_off, 8, "x64 callee has non-zero bp_off");

		RzAnalysisVar *callee_arg = rz_analysis_function_get_stack_var_at(callee, 8);
		mu_assert_notnull(callee_arg, "x64 callee stack arg at +0x8");
		RzAnalysisVar *caller_var = rz_analysis_function_get_stack_var_at(caller, -0x10);
		mu_assert_notnull(caller_var, "x64 caller local var at -0x10");

		RzType *char_ptr = rz_type_parse_string_single(core->analysis->typedb->parser, "char *", NULL);
		mu_assert_notnull(char_ptr, "parse char *");
		rz_analysis_var_set_type(caller_var, char_ptr, false);

		rz_core_analysis_esil_init_regs(core);
		rz_core_analysis_esil_init_mem(core, NULL, UT64_MAX, UT32_MAX);
		rz_analysis_esil_set_pc(rz_analysis_get_esil(core->analysis), caller->addr);
		rz_core_analysis_type_match(core, caller, NULL);

		char *retyped = rz_type_as_string(core->analysis->typedb, callee_arg->type);
		mu_assert_notnull(retyped, "x64 callee arg type string");
		mu_assert_streq(retyped, "char *", "x64 callee stack arg retyped despite non-zero bp_off");
		free(retyped);
		mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_VARTYPE, 0x0c), "x64 stack arg vartype at store");
		assert_sane(core->analysis);
		rz_core_free(core);
	}

	// 2. ARM64 Go callee stack arg at +0x8: BL writes LR without pushing SP, so caller stores
	//    the argument at [sp + 8] (NOT [sp + 0]). type_match must NOT subtract pointer size.
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_config_set(core->config, "asm.arch", "arm");
		rz_config_set_i(core->config, "asm.bits", 64);
		mu_assert_true(rz_core_file_open_load(core, "malloc://256", 0, RZ_PERM_RWX, true), "file");
		rz_core_analysis_cc_init_by_path(core, TEST_BUILD_TYPES_DIR, NULL);
		rz_config_set(core->config, "analysis.cc", "golang");

		// Callee @ 0x40:
		//   stp x29, x30, [sp, #-0x10]!
		//   mov x29, sp
		//   ldr x0, [sp, #0x18]    (sp=-0x10 -> stack_off = +0x8)
		//   ldp x29, x30, [sp], #0x10
		//   ret
		static const ut32 callee_arm64[] = {
			0xa9bf7bfdU,
			0x910003fdU,
			0xf9400fe0U,
			0xa8c17bfdU,
			0xd65f03c0U,
		};
		// Caller @ 0x00:
		//   0x00: stp x29, x30, [sp, #-0x20]!
		//   0x04: mov x29, sp
		//   0x08: ldr x0, [sp, #0x10]  (sp=-0x20 -> local var at stack_off = -0x10)
		//   0x0c: str x0, [sp, #0x8]   (store at sp + 8)
		//   0x10: bl  0x40
		//   0x14: ldp x29, x30, [sp], #0x20
		//   0x18: ret
		static const ut32 caller_arm64[] = {
			0xa9be7bfdU,
			0x910003fdU,
			0xf9400be0U,
			0xf90007e0U,
			0x9400000cU,
			0xa8c27bfdU,
			0xd65f03c0U,
		};
		ut8 buf_callee[sizeof(callee_arm64)];
		for (size_t i = 0; i < RZ_ARRAY_SIZE(callee_arm64); i++) {
			rz_write_le32(buf_callee + i * 4, callee_arm64[i]);
		}
		ut8 buf_caller[sizeof(caller_arm64)];
		for (size_t i = 0; i < RZ_ARRAY_SIZE(caller_arm64); i++) {
			rz_write_le32(buf_caller + i * 4, caller_arm64[i]);
		}
		mu_assert_true(write_bytes(core, 0x40, buf_callee, sizeof(buf_callee)), "write arm64 callee");
		mu_assert_true(write_bytes(core, 0x00, buf_caller, sizeof(buf_caller)), "write arm64 caller");
		mu_assert_true(rz_core_analysis_function_add(core, "sym.go.callee64", 0x40, false), "analyze arm64 callee");
		mu_assert_true(rz_core_analysis_function_add(core, "sym.go.caller64", 0x00, false), "analyze arm64 caller");

		RzAnalysisFunction *callee = rz_analysis_get_function_at(core->analysis, 0x40);
		RzAnalysisFunction *caller = rz_analysis_get_function_at(core->analysis, 0x00);
		mu_assert_notnull(callee, "arm64 callee");
		mu_assert_notnull(caller, "arm64 caller");

		RzAnalysisVar *callee_arg = rz_analysis_function_get_stack_var_at(callee, 8);
		mu_assert_notnull(callee_arg, "arm64 callee stack arg at +0x8");
		RzAnalysisVar *caller_var = rz_analysis_function_get_stack_var_at(caller, -0x10);
		mu_assert_notnull(caller_var, "arm64 caller local var at -0x10");

		RzType *char_ptr = rz_type_parse_string_single(core->analysis->typedb->parser, "char *", NULL);
		mu_assert_notnull(char_ptr, "parse char * for arm64");
		rz_analysis_var_set_type(caller_var, char_ptr, false);

		rz_core_analysis_esil_init_regs(core);
		rz_core_analysis_esil_init_mem(core, NULL, UT64_MAX, UT32_MAX);
		rz_analysis_esil_set_pc(rz_analysis_get_esil(core->analysis), caller->addr);
		rz_core_analysis_type_match(core, caller, NULL);

		char *retyped = rz_type_as_string(core->analysis->typedb, callee_arg->type);
		mu_assert_notnull(retyped, "arm64 callee arg type string");
		mu_assert_streq(retyped, "char *", "arm64 callee stack arg retyped without subtracting ptrsize");
		free(retyped);
		mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_VARTYPE, 0x0c), "arm64 stack arg vartype at [sp+8] store");
		assert_sane(core->analysis);
		rz_core_free(core);
	}

	mu_end;
}

int all_tests() {
	mu_run_test(test_extract_vars_stack_pointer);
	mu_run_test(test_arm_frame_pointer_vars);
	mu_run_test(test_x86_stack_var_recovery);
	mu_run_test(test_x86_chkstk_stack_delta);
	mu_run_test(test_x86_takeover_stack_vars);
	mu_run_test(test_x86_takeover_same_fcn_var_overlap);
	mu_run_test(test_golang_morestack_and_spill_vars);
	mu_run_test(test_golang_type_match_stack_args);
#if !ASAN
	mu_run_test(test_rz_analysis_var);
#endif
	mu_run_test(test_rz_analysis_function_get_stack_var_in);
	mu_run_test(test_rz_analysis_function_var_expr_for_reg_access_at);
	mu_run_test(test_stack_access_width_and_sp);
	mu_run_test(test_stack_access_unknown_or_indexed);
	mu_run_test(test_rz_analysis_var_is_arg);
	return tests_passed != tests_run;
}

mu_main(all_tests)
