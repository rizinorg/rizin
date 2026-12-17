// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_analysis.h>
#include <rz_bin.h>
#include "minunit.h"

static bool test_visual_classes_scroll(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");

	RzPVector *classes = rz_pvector_new((RzPVectorFree)rz_bin_class_free);
	mu_assert_notnull(classes, "rz_pvector_new");

	for (int i = 0; i < 15; i++) {
		RzBinClass *c = RZ_NEW0(RzBinClass);
		mu_assert_notnull(c, "RzBinClass");
		c->name = rz_str_newf("Class%02d", i);
		c->addr = 0x1000 + i;
		c->fields = rz_list_newf((RzListFree)rz_bin_class_field_free);
		c->methods = rz_list_newf((RzListFree)rz_bin_symbol_free);
		rz_pvector_push(classes, c);
	}

	RzBinClass *target_class = rz_pvector_at(classes, 12);
	for (int i = 0; i < 15; i++) {
		RzBinClassField *f = RZ_NEW0(RzBinClassField);
		mu_assert_notnull(f, "RzBinClassField");
		f->name = rz_str_newf("field%02d", i);
		f->vaddr = 0x2000 + i;
		rz_list_append(target_class->fields, f);

		RzBinSymbol *m = RZ_NEW0(RzBinSymbol);
		mu_assert_notnull(m, "RzBinSymbol");
		m->name = rz_str_newf("method%02d", i);
		m->vaddr = 0x3000 + i;
		rz_list_append(target_class->methods, m);
	}

	int idx = 12;
	RzBinClass *selected_class = rz_core_visual_classes_show(core, 'c', &idx, NULL, NULL, classes);
	mu_assert_ptreq(selected_class, target_class, "selected class at index 12");

	idx = 12;
	RzBinClassField *selected_field = rz_core_visual_classes_show(core, 'f', &idx, target_class, NULL, classes);
	mu_assert_ptreq(selected_field, rz_list_get_n(target_class->fields, 12), "selected field at index 12");

	idx = 12;
	RzBinSymbol *selected_method = rz_core_visual_classes_show(core, 'm', &idx, target_class, NULL, classes);
	mu_assert_ptreq(selected_method, rz_list_get_n(target_class->methods, 12), "selected method at index 12");

	rz_cons_reset(core->cons);
	rz_pvector_free(classes);
	rz_core_free(core);
	mu_end;
}

static bool test_visual_analysis_classes_scroll(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");

	for (int i = 0; i < 15; i++) {
		rz_core_cmdf(core, "ac Class%02d", i);
	}

	RzPVector *classes = rz_analysis_class_get_all(core->analysis, true);
	mu_assert_notnull(classes, "rz_analysis_class_get_all");
	mu_assert_eq(rz_pvector_len(classes), 15, "15 analysis classes");

	int idx = 12;
	const char *selected = rz_core_visual_analysis_classes_show(core, ' ', &idx, classes, "");
	mu_assert_streq(selected, "Class12", "selected analysis class at index 12");

	rz_cons_reset(core->cons);
	rz_pvector_free(classes);
	rz_core_free(core);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_visual_classes_scroll);
	mu_run_test(test_visual_analysis_classes_scroll);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
