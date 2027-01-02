// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util.h>
#include "../unit/minunit.h"

static bool test_eh_lsda_elf64_demangle_cpp(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/elf/demangle-test-cpp", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open demangle-test-cpp");
	rz_core_bin_load(core, "bins/elf/demangle-test-cpp", UT64_MAX);

	RzPVector *handlers = rz_core_analysis_parse_eh_lsda(core);
	mu_assert_notnull(handlers, "parse_eh_lsda");
	mu_assert("found ELF64 LSDA handlers", rz_pvector_len(handlers) >= 3);

	bool saw_catch = false;
	bool saw_cleanup = false;
	void **it;
	rz_pvector_foreach (handlers, it) {
		const RzCoreEhHandler *h = *it;
		mu_assert_eq(h->kind, RZ_CORE_EH_ITANIUM_LSDA, "itanium_lsda kind");
		if (h->is_cleanup) {
			saw_cleanup = true;
		} else {
			saw_catch = true;
			mu_assert_notnull(h->catch_type, "catch_type populated");
		}
	}
	mu_assert_true(saw_catch, "saw typed catch clause");
	mu_assert_true(saw_cleanup, "saw cleanup landing pad");
	rz_pvector_free(handlers);

	char *out = rz_core_cmd_str(core, "aaE");
	mu_assert_notnull(out, "aaE output");
	mu_assert_notnull(strstr(out, "[itanium_lsda]"), "aaE standard format");
	free(out);

	char *json = rz_core_cmd_str(core, "aaEj");
	mu_assert_notnull(json, "aaEj output");
	mu_assert_notnull(strstr(json, "\"kind\":\"itanium_lsda\""), "aaEj kind");
	free(json);

	RzFlagItem *fi = rz_flag_get(core->flags, "eh.cleanup.0");
	mu_assert_notnull(fi, "eh.cleanup.0 flag created");

	rz_core_free(core);
	mu_end;
}

static bool test_eh_lsda_elf32_class_test(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/elf/class_test", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open class_test");
	rz_core_bin_load(core, "bins/elf/class_test", UT64_MAX);

	RzPVector *handlers = rz_core_analysis_parse_eh_lsda(core);
	mu_assert_notnull(handlers, "parse_eh_lsda");
	mu_assert("found ELF32 LSDA handlers", rz_pvector_len(handlers) >= 8);
	rz_pvector_free(handlers);

	rz_core_free(core);
	mu_end;
}

static bool test_eh_lsda_pe64_msvc(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/pe/cpp_sample.exe", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open cpp_sample.exe");
	rz_core_bin_load(core, "bins/pe/cpp_sample.exe", UT64_MAX);

	RzPVector *handlers = rz_core_analysis_parse_eh_lsda(core);
	mu_assert_notnull(handlers, "parse_eh_lsda on PE64");
	// cpp_sample.exe has MSVC FuncInfo unwind entries
	mu_assert("found PE64 MSVC EH handlers", rz_pvector_len(handlers) > 0);
	void **it;
	rz_pvector_foreach (handlers, it) {
		const RzCoreEhHandler *h = *it;
		mu_assert_eq(h->kind, RZ_CORE_EH_MSVC_FH3, "msvc_fh3 kind");
	}
	rz_pvector_free(handlers);

	char *json = rz_core_cmd_str(core, "aaEj");
	mu_assert_notnull(json, "aaEj on PE64");
	free(json);

	rz_core_free(core);
	mu_end;
}

static bool test_eh_lsda_rebased_and_physical_mode(void) {
	// 1. Rebased ELF64 binary (baddr_shift != 0)
	const ut64 custom_baddr = 0x100000ULL;
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/elf/demangle-test-cpp", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open demangle-test-cpp");
	rz_core_bin_load(core, "bins/elf/demangle-test-cpp", custom_baddr);

	RzPVector *handlers = rz_core_analysis_parse_eh_lsda(core);
	mu_assert_notnull(handlers, "parse_eh_lsda rebased");
	mu_assert("found ELF64 LSDA handlers when rebased", rz_pvector_len(handlers) >= 3);
	const RzCoreEhHandler *h0 = rz_pvector_at(handlers, 0);
	mu_assert("rebased handler_addr shifted by baddr", h0->handler_addr >= custom_baddr);
	mu_assert("rebased lsda_addr shifted by baddr", h0->lsda_addr >= custom_baddr);
	rz_pvector_free(handlers);

	// 2. Physical mode (io.va = false)
	rz_config_set_b(core->config, "io.va", false);
	handlers = rz_core_analysis_parse_eh_lsda(core);
	mu_assert_notnull(handlers, "parse_eh_lsda io.va=false");
	mu_assert("found ELF64 LSDA handlers in io.va=false mode", rz_pvector_len(handlers) >= 3);
	const RzCoreEhHandler *hp0 = rz_pvector_at(handlers, 0);
	mu_assert("physical mode handler_addr mapped below custom_baddr", hp0->handler_addr < custom_baddr);
	rz_pvector_free(handlers);

	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_eh_lsda_elf64_demangle_cpp);
	mu_run_test(test_eh_lsda_elf32_class_test);
	mu_run_test(test_eh_lsda_pe64_msvc);
	mu_run_test(test_eh_lsda_rebased_and_physical_mode);
	return tests_passed != tests_run;
}

mu_main(all_tests)
