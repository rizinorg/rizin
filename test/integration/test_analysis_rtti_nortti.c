// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"

static bool test_msvc_nortti_stripped_classes_and_ctors(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");

	RzCoreFile *fh = rz_core_file_open(core, "bins/pe/cpp-msvc-nortti-x86.exe", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open cpp-msvc-nortti-x86.exe");
	rz_core_bin_load(core, "bins/pe/cpp-msvc-nortti-x86.exe", UT64_MAX);
	rz_core_analysis_all(core);
	rz_core_analysis_refs(core, 0);
	rz_analysis_class_recover_all(core->analysis);

	RzPVector *classes = rz_analysis_class_get_all(core->analysis, false);
	mu_assert_notnull(classes, "classes recovered on -fno-rtti PE");
	mu_assert_eq(rz_pvector_len(classes), 2, "exactly 2 real stripped classes recovered");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "class_0x412160"), "Album class_0x412160 exists");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "class_0x41219c"), "InAbsentia class_0x41219c exists");
	mu_assert_false(rz_analysis_class_exists(core->analysis, "class_0x41210c"), "non-vtable pointer 0x41210c excluded");
	mu_assert_false(rz_analysis_class_exists(core->analysis, "class_0x4121f8"), "non-vtable global 0x4121f8 excluded");

	RzVector *bases = rz_analysis_class_base_get_all(core->analysis, "class_0x41219c");
	mu_assert_notnull(bases, "class_0x41219c bases");
	mu_assert_eq(rz_vector_len(bases), 1, "InAbsentia inherits from Album");
	RzAnalysisBaseClass *base = rz_vector_index_ptr(bases, 0);
	mu_assert_streq(base->class_name, "class_0x412160", "base class is class_0x412160");
	rz_vector_free(bases);

	bool found_ctor = false;
	bool found_vtable = false;
	void **it;
	rz_pvector_foreach (classes, it) {
		SdbKv *kv = *it;
		const char *cls = sdbkv_key(kv);
		RzVector *vts = rz_analysis_class_vtable_get_all(core->analysis, cls);
		if (vts && !rz_vector_empty(vts)) {
			found_vtable = true;
		}
		rz_vector_free(vts);

		RzVector *meths = rz_analysis_class_method_get_all(core->analysis, cls);
		RzAnalysisMethod *m;
		rz_vector_foreach (meths, m) {
			if (m->method_type == RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR) {
				found_ctor = true;
			}
		}
		rz_vector_free(meths);
	}
	rz_pvector_free(classes);

	mu_assert_true(found_vtable, "stripped classes have vtables");
	mu_assert_true(found_ctor, "constructors autorecognized from vtable xrefs");

	rz_core_free(core);
	mu_end;
}

static bool test_pelles_c_no_fake_classes(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");

	RzCoreFile *fh = rz_core_file_open(core, "bins/abi_bins/pe/compilers/echo_64_pelleC.exe", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open echo_64_pelleC.exe");
	rz_core_bin_load(core, "bins/abi_bins/pe/compilers/echo_64_pelleC.exe", UT64_MAX);
	rz_core_analysis_all(core);
	rz_analysis_class_recover_all(core->analysis);

	RzPVector *classes = rz_analysis_class_get_all(core->analysis, false);
	mu_assert_eq(classes ? rz_pvector_len(classes) : 0, 0, "plain C binary must not synthesize fake classes");
	rz_pvector_free(classes);

	rz_core_free(core);
	mu_end;
}

static bool test_rtti_null_bin_no_crash(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "rz_analysis_new");
	mu_assert_true(rz_analysis_use(analysis, "x86"), "use x86");
	rz_analysis_set_bits(analysis, 64);

	RVTableContext ctx = { 0 };
	mu_assert_true(rz_analysis_vtable_begin(analysis, &ctx), "vtable_begin");
	RzList *empty = rz_list_new();
	mu_assert_notnull(empty, "rz_list_new");

	rz_analysis_rtti_itanium_recover_all(&ctx, empty);
	rz_analysis_rtti_msvc_recover_all(&ctx, empty);

	rz_list_free(empty);
	rz_analysis_free(analysis);
	mu_end;
}

static void add_dummy_polymorphic_class(RzAnalysis *analysis, const char *cls, ut64 vt_addr) {
	rz_analysis_class_create(analysis, cls);
	RzAnalysisVTable vt = {
		.id = NULL,
		.offset = 0,
		.addr = vt_addr,
		.size = 8,
	};
	rz_analysis_class_vtable_set(analysis, cls, &vt);
	rz_analysis_class_vtable_fini(&vt);
}

static RzBinSymbol *make_func_sym(const char *name, const char *dname, ut64 vaddr) {
	RzBinSymbol *sym = rz_bin_symbol_new(name, vaddr, vaddr);
	if (!sym) {
		return NULL;
	}
	sym->dname = rz_str_dup(dname);
	sym->type = RZ_BIN_TYPE_FUNC_STR;
	return sym;
}

static bool test_itanium_symbol_linking_edge_cases(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");

	RzCoreFile *fh = rz_core_file_open(core, "bins/elf/analysis/classes_Polygon", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open classes_Polygon");
	rz_core_bin_load(core, "bins/elf/analysis/classes_Polygon", UT64_MAX);

	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	RzPVector *secs = rz_bin_object_get_sections(obj);
	ut64 text_va = 0, rodata_va = 0;
	void **it;
	rz_pvector_foreach (secs, it) {
		RzBinSection *s = *it;
		if (!s->is_segment && RZ_STR_EQ(s->name, ".text")) {
			text_va = s->vaddr;
		} else if (!s->is_segment && RZ_STR_EQ(s->name, ".rodata")) {
			rodata_va = s->vaddr;
		}
	}
	rz_pvector_free(secs);
	mu_assert_neq(text_va, 0, "found .text");
	mu_assert_neq(rodata_va, 0, "found .rodata");

	add_dummy_polymorphic_class(core->analysis, "Foo", rodata_va + 0x10);
	add_dummy_polymorphic_class(core->analysis, "Outer", rodata_va + 0x20);
	add_dummy_polymorphic_class(core->analysis, "(anonymous namespace)::Anon", rodata_va + 0x30);
	add_dummy_polymorphic_class(core->analysis, "Map<int, int>", rodata_va + 0x40);
	add_dummy_polymorphic_class(core->analysis, "ns::Tpl<std::string>", rodata_va + 0x50);

	// Pre-populate a virtual method with a comma in real_name to verify re-escaping on update
	RzAnalysisMethod existing_map_dtor = {
		.name = rz_str_dup("map_dtor"),
		.real_name = rz_str_dup("Map<int#_# int>::~Map<int#_# int>"),
		.addr = text_va + 0x80,
		.vtable_offset = 0,
		.method_type = RZ_ANALYSIS_CLASS_METHOD_VIRTUAL,
	};
	rz_analysis_class_method_set(core->analysis, "Map<int, int>", &existing_map_dtor);
	rz_analysis_class_method_fini(&existing_map_dtor);

	// Pre-populate a virtual method on Rectangle sharing its short name but qualified by Base
	rz_analysis_class_create(core->analysis, "Rectangle");
	RzAnalysisMethod base_virt = {
		.name = rz_str_dup("base_rect"),
		.real_name = rz_str_dup("Base::Rectangle"),
		.addr = text_va + 0x88,
		.vtable_offset = 0,
		.method_type = RZ_ANALYSIS_CLASS_METHOD_VIRTUAL,
	};
	rz_analysis_class_method_set(core->analysis, "Rectangle", &base_virt);
	rz_analysis_class_method_fini(&base_virt);

	RzBinSymbol *added[] = {
		make_func_sym("_ZN3Foo10parse_C1EDEv", "Foo::parse_C1ED()", text_va + 0x10),
		make_func_sym("_ZN3Foo3barE3D0E", "Foo::bar(D0E)", text_va + 0x14),
		make_func_sym("_ZN3Foo3barI2C2EEvv", "Foo::bar<C2>()", text_va + 0x18),
		make_func_sym("_ZZN3FooC1EvENKUlvE_clEv", "Foo::Foo()::{lambda()#1}::operator()()", text_va + 0x1c),
		make_func_sym("_ZN3FooC1E3D0E", "Foo::Foo(D0E)", text_va + 0x20),
		make_func_sym("_ZN3FooC1B5cxx11Ev", "Foo::Foo()", text_va + 0x24),
		make_func_sym("_ZN3FooC2B5cxx11Ev", "Foo::Foo()", text_va + 0x28),
		make_func_sym("_ZN3Foo3setEi", "Foo::set(int)", text_va + 0x2c),
		make_func_sym("_ZN3Foo3setEd", "Foo::set(double)", text_va + 0x30),
		make_func_sym("_ZN3FooltERKS_", "Foo::operator<(Foo const&)", text_va + 0x34),
		make_func_sym("_ZN3FoolsEi", "Foo::operator<<(int)", text_va + 0x38),
		make_func_sym("_ZN3FooclEi", "Foo::operator()(int)", text_va + 0x3c),
		make_func_sym("_ZN3FoocvN5Outer5InnerEEv", "Foo::operator Outer::Inner()", text_va + 0x40),
		make_func_sym("op@a", "Foo::operator==(Foo const&)", text_va + 0x44),
		make_func_sym("op?a", "Foo::operator!=(Foo const&)", text_va + 0x48),
		make_func_sym("_ZN12_GLOBAL__N_14Anon3runEv", "(anonymous namespace)::Anon::run()", text_va + 0x4c),
		make_func_sym("_ZN3MapIiiED0Ev", "Map<int, int>::~Map()", text_va + 0x80),
		make_func_sym("_ZN2ns3TplINSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEEC1Ev", "ns::Tpl<std::string>::Tpl<std::string>()", text_va + 0x50),
	};
	RzPVector *syms = (RzPVector *)rz_bin_object_get_symbols(obj);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(added); i++) {
		mu_assert_notnull(added[i], "make_func_sym");
		rz_pvector_push(syms, added[i]);
	}

	rz_analysis_rtti_recover_all(core->analysis);

	RzAnalysisMethod m = { 0 };
	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x10, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "parse_C1ED linked");
	mu_assert_eq(m.method_type, RZ_ANALYSIS_CLASS_METHOD_DEFAULT, "parse_C1ED not misclassified as ctor");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x14, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "bar(D0E) linked");
	mu_assert_eq(m.method_type, RZ_ANALYSIS_CLASS_METHOD_DEFAULT, "bar(D0E) not misclassified as dtor");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x18, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "bar<C2> linked");
	mu_assert_eq(m.method_type, RZ_ANALYSIS_CLASS_METHOD_DEFAULT, "bar<C2> not misclassified as ctor");
	rz_analysis_class_method_fini(&m);

	mu_assert_neq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x1c, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "lambda inside ctor not linked onto Foo");

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x20, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "Foo(D0E) linked");
	mu_assert_eq(m.method_type, RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR, "Foo(D0E) is ctor, not dtor");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x24, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "C1 ABI-tagged ctor linked");
	mu_assert_eq(m.method_type, RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR, "C1 ABI-tagged ctor classified");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x28, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "C2 ABI-tagged ctor coexists with C1");
	mu_assert_eq(m.method_type, RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR, "C2 ABI-tagged ctor classified");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x2c, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "set(int) linked");
	rz_analysis_class_method_fini(&m);
	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x30, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "set(double) coexists with set(int)");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x34, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "operator< linked");
	mu_assert_streq(m.real_name, "operator<", "operator< strips parameter list");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x38, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "operator<< linked");
	mu_assert_streq(m.real_name, "operator<<", "operator<< strips parameter list");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x3c, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "operator() linked");
	mu_assert_streq(m.real_name, "operator()", "operator() strips parameter list");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x40, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "conversion operator attached to Foo");
	mu_assert_streq(m.real_name, "operator Outer::Inner", "conversion operator name preserved");
	rz_analysis_class_method_fini(&m);
	mu_assert_neq(rz_analysis_class_method_get_by_addr(core->analysis, "Outer", text_va + 0x40, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "conversion operator not attached to Outer");

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x44, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "op@a linked");
	rz_analysis_class_method_fini(&m);
	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Foo", text_va + 0x48, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "op?a coexists despite SDB key collision");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "(anonymous namespace)::Anon", text_va + 0x4c, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "anonymous namespace method linked");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Map<int, int>", text_va + 0x80, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "Map dtor retrieved");
	mu_assert_eq(m.method_type, RZ_ANALYSIS_CLASS_METHOD_VIRTUAL_DESTRUCTOR, "Map dtor updated to virtual destructor");
	mu_assert_streq(m.real_name, "Map<int, int>::~Map<int, int>", "comma in real_name preserved after update");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "ns::Tpl<std::string>", text_va + 0x50, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "qualified template ctor linked");
	mu_assert_eq(m.method_type, RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR, "qualified template ctor classified");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "Rectangle", text_va + 0x88, &m), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "Base::Rectangle still present");
	mu_assert_eq(m.method_type, RZ_ANALYSIS_CLASS_METHOD_VIRTUAL, "inherited virtual method not overwritten as constructor");
	rz_analysis_class_method_fini(&m);

	for (size_t i = 0; i < RZ_ARRAY_SIZE(added); i++) {
		rz_bin_symbol_free(rz_pvector_pop(syms));
	}
	rz_core_free(core);
	mu_end;
}

static bool test_itanium_symbol_linking_and_dtor_tagging(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");

	RzCoreFile *fh = rz_core_file_open(core, "bins/elf/analysis/classes_Polygon", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open classes_Polygon");
	rz_core_bin_load(core, "bins/elf/analysis/classes_Polygon", UT64_MAX);
	rz_analysis_rtti_recover_all(core->analysis);

	mu_assert_true(rz_analysis_class_exists(core->analysis, "Polygon"), "Polygon exists");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "Rectangle"), "Rectangle exists");

	// Even without running aaC first, avrr should link non-virtual methods and tag ctors/dtors from symbols
	RzVector *meths = rz_analysis_class_method_get_all(core->analysis, "Polygon");
	mu_assert_notnull(meths, "Polygon methods");
	bool has_ctor = false, has_dtor = false, has_nonvirt = false;
	RzAnalysisMethod *m;
	rz_vector_foreach (meths, m) {
		if (m->method_type == RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR) {
			has_ctor = true;
		}
		if (m->method_type == RZ_ANALYSIS_CLASS_METHOD_DESTRUCTOR ||
			m->method_type == RZ_ANALYSIS_CLASS_METHOD_VIRTUAL_DESTRUCTOR) {
			has_dtor = true;
		}
		if (m->real_name && strstr(m->real_name, "set_values")) {
			has_nonvirt = true;
		}
	}
	rz_vector_free(meths);
	mu_assert_true(has_ctor, "Polygon ctor tagged via avrr");
	mu_assert_true(has_dtor, "Polygon dtor tagged via avrr");
	mu_assert_true(has_nonvirt, "Polygon non-virtual set_values linked via avrr");

	rz_core_free(core);
	mu_end;
}

static bool test_itanium_symbol_linking_rebased(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");

	const ut64 baddr = 0x10000000;
	RzCoreFile *fh = rz_core_file_open(core, "bins/elf/analysis/classes_Polygon", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open rebased classes_Polygon");
	rz_core_bin_load(core, "bins/elf/analysis/classes_Polygon", baddr);
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	const ut64 shift = obj->baddr_shift;
	mu_assert_neq(shift, 0, "rebased binary has non-zero baddr_shift");

	// Find an executable section's unshifted base vaddr.
	ut64 raw_text_va = 0;
	void **sit;
	rz_pvector_foreach (obj->sections, sit) {
		RzBinSection *s = *sit;
		if (s && !s->is_segment && (s->perm & RZ_PERM_X) && s->vsize >= 0x40) {
			raw_text_va = s->vaddr;
			break;
		}
	}
	mu_assert_true(raw_text_va != 0, "found executable section");

	add_dummy_polymorphic_class(core->analysis, "RebasedCls", raw_text_va + shift + 0x100);

	RzBinSymbol *sym_ctor = make_func_sym("_ZN10RebasedClsC1Ev", "RebasedCls::RebasedCls()", raw_text_va + 0x10);
	RzBinSymbol *sym_meth = make_func_sym("_ZN10RebasedCls3fooEv", "RebasedCls::foo()", raw_text_va + 0x20);
	mu_assert_notnull(sym_ctor, "make rebased ctor");
	mu_assert_notnull(sym_meth, "make rebased meth");
	RzPVector *syms = (RzPVector *)rz_bin_object_get_symbols(obj);
	rz_pvector_push(syms, sym_ctor);
	rz_pvector_push(syms, sym_meth);

	RVTableContext ctx = { 0 };
	mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "vtable_begin");
	RzList *empty = rz_list_new();
	mu_assert_notnull(empty, "rz_list_new");
	rz_analysis_rtti_itanium_recover_all(&ctx, empty);
	rz_list_free(empty);

	RzAnalysisMethod m = { 0 };
	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "RebasedCls", raw_text_va + shift + 0x10, &m),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "rebased ctor linked at shifted VA");
	mu_assert_eq(m.method_type, RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR, "rebased ctor classified");
	rz_analysis_class_method_fini(&m);

	mu_assert_eq(rz_analysis_class_method_get_by_addr(core->analysis, "RebasedCls", raw_text_va + shift + 0x20, &m),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "rebased method linked at shifted VA");
	rz_analysis_class_method_fini(&m);

	mu_assert_neq(rz_analysis_class_method_get_by_addr(core->analysis, "RebasedCls", raw_text_va + 0x10, &m),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "rebased ctor not linked at unshifted VA");

	rz_bin_symbol_free(rz_pvector_pop(syms));
	rz_bin_symbol_free(rz_pvector_pop(syms));
	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_msvc_nortti_stripped_classes_and_ctors);
	mu_run_test(test_pelles_c_no_fake_classes);
	mu_run_test(test_rtti_null_bin_no_crash);
	mu_run_test(test_itanium_symbol_linking_and_dtor_tagging);
	mu_run_test(test_itanium_symbol_linking_rebased);
	mu_run_test(test_itanium_symbol_linking_edge_cases);
	return tests_passed != tests_run;
}

mu_main(all_tests)
