// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_core.h>
#include "minunit.h"

static bool test_swift_rtti_null_guards_and_leaks(void) {
	// Standalone RzAnalysis with NULL binb.bin and iob.io must not crash
	RzAnalysis *bare = rz_analysis_new(NULL);
	mu_assert_notnull(bare, "rz_analysis_new");
	rz_analysis_rtti_swift(bare);
	rz_analysis_free(bare);

	// RzCore with two Swift classes (Child -> Base), NULL class entry, NULL field name,
	// and non-Mach-O base address 0x400000 (verifies no hardcoded +0x100000000 and no leaks).
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	const ut64 base = 0x400000;
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x1000", RZ_PERM_RW, base);
	mu_assert_notnull(cf, "open malloc");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RW, 0, base, 0x1000);
	mu_assert_true(rz_core_bin_load(core, "malloc://0x1000", base), "bin load");
	rz_config_set_i(core->config, "asm.bits", 64);

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "binfile");
	mu_assert_notnull(bf->o, "binobj");
	if (!bf->o->classes) {
		bf->o->classes = rz_pvector_new((RzPVectorFree)rz_bin_class_free);
	}

	const ut64 base_meta = base + 0x100;
	const ut64 child_meta = base + 0x200;
	ut8 ptr_bytes[8];
	rz_write_le64(ptr_bytes, base_meta);
	mu_assert_true(rz_io_write_at(core->io, child_meta + 8, ptr_bytes, sizeof(ptr_bytes)), "write superclass ptr");

	RzBinClass *cls_base = RZ_NEW0(RzBinClass);
	cls_base->name = rz_str_dup("Base");
	cls_base->fields = rz_list_newf((RzListFree)rz_bin_class_field_free);
	RzBinClassField *f_base = RZ_NEW0(RzBinClassField);
	f_base->name = rz_str_dup("type metadata for Base");
	f_base->vaddr = 0x100;
	rz_list_append(cls_base->fields, f_base);
	RzBinClassField *f_noname = RZ_NEW0(RzBinClassField);
	f_noname->vaddr = 0x300;
	rz_list_append(cls_base->fields, f_noname);
	rz_pvector_push(bf->o->classes, cls_base);

	// NULL class entry and class with NULL fields must not crash
	rz_pvector_push(bf->o->classes, NULL);
	RzBinClass *cls_empty = RZ_NEW0(RzBinClass);
	cls_empty->name = rz_str_dup("Empty");
	rz_pvector_push(bf->o->classes, cls_empty);

	RzBinClass *cls_child = RZ_NEW0(RzBinClass);
	cls_child->name = rz_str_dup("Child");
	cls_child->fields = rz_list_newf((RzListFree)rz_bin_class_field_free);
	RzBinClassField *f_child = RZ_NEW0(RzBinClassField);
	f_child->name = rz_str_dup("type metadata for Child");
	f_child->vaddr = 0x200;
	rz_list_append(cls_child->fields, f_child);
	rz_pvector_push(bf->o->classes, cls_child);

	rz_analysis_class_create(core->analysis, "Base");
	rz_analysis_class_create(core->analysis, "Child");
	RzAnalysisMethod m_init = {
		.name = "Child_init",
		.real_name = "Child_init",
		.addr = base + 0x400,
		.vtable_offset = -1,
		.method_type = RZ_ANALYSIS_CLASS_METHOD_DEFAULT,
	};
	rz_analysis_class_method_set(core->analysis, "Child", &m_init);

	// NULL iob.io guard
	RzIOBind *iob = rz_analysis_get_io_bind(core->analysis);
	RzIO *saved_io = iob->io;
	iob->io = NULL;
	rz_analysis_rtti_swift(core->analysis);
	iob->io = saved_io;

	// Normal run must link Child -> Base, tag init as constructor, and not leak or double-free
	rz_analysis_rtti_swift(core->analysis);

	RzVector *bases = rz_analysis_class_base_get_all(core->analysis, "Child");
	mu_assert_notnull(bases, "Child bases");
	mu_assert_eq(rz_vector_len(bases), 1, "Child has 1 base");
	const RzAnalysisBaseClass *b0 = rz_vector_index_ptr(bases, 0);
	mu_assert_streq(b0->class_name, "Base", "Child inherits Base");
	rz_vector_free(bases);

	RzAnalysisMethod got = { 0 };
	mu_assert_eq(rz_analysis_class_method_get(core->analysis, "Child", "Child_init", &got),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "get Child_init");
	mu_assert_eq(got.method_type, RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR, "Child_init is constructor");
	rz_analysis_class_method_fini(&got);

	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_swift_rtti_null_guards_and_leaks);
	return tests_passed != tests_run;
}

mu_main(all_tests)
