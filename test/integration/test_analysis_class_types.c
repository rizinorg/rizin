// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"

static RzAnalysisVar *find_reg_arg0(RzAnalysisFunction *fcn) {
	void **it;
	rz_pvector_foreach (&fcn->vars, it) {
		RzAnalysisVar *var = *it;
		if (var->storage.type == RZ_ANALYSIS_VAR_STORAGE_REG &&
			rz_analysis_var_is_arg(var) &&
			rz_analysis_var_get_argnum(var) == 0) {
			return var;
		}
	}
	return NULL;
}

static bool struct_has_member(RzBaseType *bt, const char *name) {
	if (!bt || bt->kind != RZ_BASE_TYPE_KIND_STRUCT) {
		return false;
	}
	RzTypeStructMember *m;
	rz_vector_foreach (&bt->struct_data.members, m) {
		if (RZ_STR_EQ(m->name, name)) {
			return true;
		}
	}
	return false;
}

static bool test_class_to_type_nested_inheritance(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set_i(core->config, "asm.bits", 64);

	rz_core_cmd0(core, "ac BaseA");
	rz_core_cmd0(core, "ac BaseB");
	rz_core_cmd0(core, "ac Derived");
	rz_core_cmd0(core, "acv BaseA 0x1000 0 16");
	rz_core_cmd0(core, "acm BaseA foo 0x2000 0");
	rz_core_cmd0(core, "acm BaseA bar 0x2010 8");
	rz_core_cmd0(core, "acv BaseB 0x1100 0 8");
	rz_core_cmd0(core, "acm BaseB baz 0x2020 0");
	rz_core_cmd0(core, "acb Derived BaseA 0");
	rz_core_cmd0(core, "acb Derived BaseB 16");
	rz_core_cmd0(core, "acv Derived 0x1200 0 16");

	mu_assert_true(rz_analysis_class_to_type(core->analysis, "Derived"), "class_to_type Derived");

	RzTypeDB *tdb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *vt_a = rz_type_db_get_struct(tdb, "BaseA_vtable");
	mu_assert_notnull(vt_a, "BaseA_vtable struct created");
	mu_assert_eq(rz_vector_len(&vt_a->struct_data.members), 2, "BaseA_vtable has 2 slots");

	RzBaseType *bt_a = rz_type_db_get_struct(tdb, "BaseA");
	mu_assert_notnull(bt_a, "BaseA struct created");
	mu_assert_eq(rz_vector_len(&bt_a->struct_data.members), 1, "BaseA has vptr member");
	RzTypeStructMember *m0 = rz_vector_index_ptr(&bt_a->struct_data.members, 0);
	mu_assert_streq(m0->name, "vptr", "BaseA member 0 is vptr");
	mu_assert_eq(m0->offset, 0, "BaseA vptr @ 0");

	RzBaseType *bt_d = rz_type_db_get_struct(tdb, "Derived");
	mu_assert_notnull(bt_d, "Derived struct created");
	mu_assert_eq(rz_vector_len(&bt_d->struct_data.members), 2, "Derived nests BaseA & BaseB");
	RzTypeStructMember *dm0 = rz_vector_index_ptr(&bt_d->struct_data.members, 0);
	RzTypeStructMember *dm1 = rz_vector_index_ptr(&bt_d->struct_data.members, 1);
	mu_assert_streq(dm0->name, "base_BaseA", "Derived member 0 is base_BaseA");
	mu_assert_eq(dm0->offset, 0, "base_BaseA @ 0");
	mu_assert_streq(dm1->name, "base_BaseB", "Derived member 1 is base_BaseB");
	mu_assert_eq(dm1->offset, 16, "base_BaseB @ 16");

	// Verify act & actj CLI commands
	char *out = rz_core_cmd_str(core, "actj Derived");
	mu_assert_notnull(out, "actj output");
	mu_assert_true(strstr(out, "\"class\":\"Derived\"") != NULL, "actj contains Derived");
	free(out);

	rz_core_free(core);
	mu_end;
}

static bool test_class_to_type_cap_and_overflow(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "rz_analysis_new");
	rz_analysis_set_bits(analysis, 64);

	mu_assert_eq(rz_analysis_class_create(analysis, "HugeVt"), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "create HugeVt");
	RzAnalysisVTable vt = {
		.id = "0",
		.offset = UT64_MAX - 2,
		.addr = 0x1000,
		.size = UT64_MAX,
	};
	mu_assert_eq(rz_analysis_class_vtable_set(analysis, "HugeVt", &vt), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "set HugeVt vtable");

	// Also exercises analysis->binb.bin == NULL without triggering precondition warnings
	mu_assert_eq(rz_analysis_class_apply_method_types(analysis, "HugeVt"), 0, "no methods to type");

	RzTypeDB *tdb = rz_analysis_get_type_db(analysis);
	RzBaseType *vbt = rz_type_db_get_struct(tdb, "HugeVt_vtable_0xfffffffffffffffd");
	mu_assert_notnull(vbt, "HugeVt vtable struct created");
	mu_assert_eq(rz_vector_len(&vbt->struct_data.members), 4096, "vtable slots capped at 4096");
	mu_assert_eq(vbt->size, UT64_MAX, "vtable bit-size saturates on overflow");

	RzBaseType *bt = rz_type_db_get_struct(tdb, "HugeVt");
	mu_assert_notnull(bt, "HugeVt struct created");
	mu_assert_eq(bt->size, UT64_MAX, "class bit-size saturates on overflow");

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_class_to_type_cycles(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "rz_analysis_new");
	rz_analysis_set_bits(analysis, 64);

	mu_assert_eq(rz_analysis_class_create(analysis, "Self"), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "create Self");
	RzAnalysisBaseClass self_base = { .id = "0", .offset = 0, .class_name = "Self" };
	mu_assert_eq(rz_analysis_class_base_set(analysis, "Self", &self_base), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "Self -> Self");

	mu_assert_eq(rz_analysis_class_create(analysis, "CycA"), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "create CycA");
	mu_assert_eq(rz_analysis_class_create(analysis, "CycB"), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "create CycB");
	RzAnalysisBaseClass ba = { .id = "0", .offset = 0, .class_name = "CycB" };
	RzAnalysisBaseClass bb = { .id = "0", .offset = 0, .class_name = "CycA" };
	mu_assert_eq(rz_analysis_class_base_set(analysis, "CycA", &ba), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "CycA -> CycB");
	mu_assert_eq(rz_analysis_class_base_set(analysis, "CycB", &bb), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "CycB -> CycA");

	// Run repeatedly to simulate no-arg `act` across already-saved structs
	mu_assert_true(rz_analysis_class_to_type(analysis, "Self"), "to_type Self #1");
	mu_assert_true(rz_analysis_class_to_type(analysis, "Self"), "to_type Self #2");
	mu_assert_true(rz_analysis_class_to_type(analysis, "CycA"), "to_type CycA #1");
	mu_assert_true(rz_analysis_class_to_type(analysis, "CycB"), "to_type CycB");
	mu_assert_true(rz_analysis_class_to_type(analysis, "CycA"), "to_type CycA #2");

	RzTypeDB *tdb = rz_analysis_get_type_db(analysis);
	RzBaseType *self_bt = rz_type_db_get_struct(tdb, "Self");
	mu_assert_notnull(self_bt, "Self struct created");
	mu_assert_false(struct_has_member(self_bt, "base_Self"), "Self does not embed itself");

	RzBaseType *ca = rz_type_db_get_struct(tdb, "CycA");
	RzBaseType *cb = rz_type_db_get_struct(tdb, "CycB");
	mu_assert_notnull(ca, "CycA struct created");
	mu_assert_notnull(cb, "CycB struct created");
	mu_assert_false(struct_has_member(ca, "base_CycB") && struct_has_member(cb, "base_CycA"),
		"CycA and CycB do not mutually embed by value");

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_class_apply_method_types_stack_cc(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set_i(core->config, "asm.bits", 32);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set(core->config, "analysis.cpp.abi", "itanium");

	rz_core_cmd0(core, "ac StackCls");
	rz_core_cmd0(core, "acm StackCls foo 0x1000");
	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "foo", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create foo");
	rz_core_cmd0(core, "afc cdecl @ 0x1000");
	mu_assert_streq(fcn->cc, "cdecl", "foo uses cdecl");

	ut64 typed = rz_analysis_class_apply_method_types(core->analysis, "StackCls");
	mu_assert_eq(typed, 0, "stack-only cdecl does not create bogus REG var");
	mu_assert_eq(rz_pvector_len(&fcn->vars), 0, "no bogus stack variable added");

	rz_core_free(core);
	mu_end;
}

static bool test_class_apply_this_typing_real_binaries(void) {
	// 1. x86-64 Itanium ELF binary: arg0 (rdi) typed as struct A *this
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *fh = rz_core_file_open(core, "bins/elf/analysis/elf-virtualtable", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open elf-virtualtable");
	rz_core_bin_load(core, "bins/elf/analysis/elf-virtualtable", UT64_MAX);
	rz_core_cmd0(core, "aaa");

	RzAnalysisFunction *greet = rz_analysis_get_function_at(core->analysis, 0x400ac8);
	mu_assert_notnull(greet, "found A::greet");
	int argnum_before = greet->argnum;

	ut64 typed = rz_analysis_class_apply_method_types(core->analysis, "A");
	mu_assert_true(typed >= 2, "typed >= 2 methods of class A");
	mu_assert_eq(greet->argnum, argnum_before, "argnum not inflated on first call");
	rz_analysis_class_apply_method_types(core->analysis, "A");
	mu_assert_eq(greet->argnum, argnum_before, "argnum not inflated on repeated call");

	RzTypeDB *tdb = rz_analysis_get_type_db(core->analysis);
	mu_assert_notnull(rz_type_db_get_struct(tdb, "A"), "struct A in typedb");
	mu_assert_notnull(rz_type_db_get_struct(tdb, "A_vtable"), "struct A_vtable in typedb");

	RzAnalysisVar *arg0 = find_reg_arg0(greet);
	mu_assert_notnull(arg0, "A::greet has arg0");
	char *tstr = rz_type_as_string(tdb, arg0->type);
	mu_assert_streq(tstr, "struct A *", "A::greet arg0 typed as struct A *");
	free(tstr);
	rz_core_free(core);

	// 2. x86-32 MSVC PE binary: cdecl-thiscall-ms (ecx) applied and arg0 typed as struct Album *
	core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new msvc");
	fh = rz_core_file_open(core, "bins/pe/cpp-msvc-x86.exe", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open cpp-msvc-x86.exe");
	rz_core_bin_load(core, "bins/pe/cpp-msvc-x86.exe", UT64_MAX);
	rz_core_cmd0(core, "aaa");
	rz_core_cmd0(core, "af @ 0x40105d");

	char *act_all = rz_core_cmd_str(core, "act");
	mu_assert_notnull(act_all, "act all output");
	mu_assert_true(strstr(act_all, "class Album:") != NULL, "act synced Album");
	mu_assert_true(strstr(act_all, "class InAbsentia:") != NULL, "act synced InAbsentia");
	free(act_all);

	tdb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *inab = rz_type_db_get_struct(tdb, "InAbsentia");
	mu_assert_notnull(inab, "struct InAbsentia in typedb");
	mu_assert_true(rz_vector_len(&inab->struct_data.members) >= 1, "InAbsentia embeds base_Album");
	RzTypeStructMember *bm = rz_vector_index_ptr(&inab->struct_data.members, 0);
	mu_assert_streq(bm->name, "base_Album", "InAbsentia member 0 is base_Album");

	RzAnalysisFunction *dtor = rz_analysis_get_function_at(core->analysis, 0x40105d);
	mu_assert_notnull(dtor, "found Album::virtual_0");
	mu_assert_streq(dtor->cc, "cdecl-thiscall-ms", "MSVC method uses cdecl-thiscall-ms");
	RzAnalysisVar *this_var = rz_analysis_function_get_var_byname(dtor, "this");
	mu_assert_notnull(this_var, "Album::virtual_0 has this var");
	mu_assert_eq(this_var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "MSVC arg0 is register");
	mu_assert_streq(this_var->storage.reg, "ecx", "MSVC arg0 is ecx");
	mu_assert_true(rz_analysis_var_is_arg(this_var), "MSVC arg0 marked as formal arg");
	char *dtor_tstr = rz_type_as_string(tdb, this_var->type);
	mu_assert_streq(dtor_tstr, "struct Album *", "MSVC arg0 typed as struct Album *");
	free(dtor_tstr);

	RzAnalysisVar *stack_arg = rz_analysis_function_get_stack_var_at(dtor, 0x4);
	mu_assert_notnull(stack_arg, "stack + 0x4 deleting-dtor flag preserved");
	char *stack_tstr = rz_type_as_string(tdb, stack_arg->type);
	mu_assert_false(RZ_STR_EQ(stack_tstr, "struct Album *"), "stack + 0x4 not overwritten as this");
	free(stack_tstr);

	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_class_to_type_nested_inheritance);
	mu_run_test(test_class_to_type_cap_and_overflow);
	mu_run_test(test_class_to_type_cycles);
	mu_run_test(test_class_apply_method_types_stack_cc);
	mu_run_test(test_class_apply_this_typing_real_binaries);
	return tests_passed != tests_run;
}

mu_main(all_tests)
