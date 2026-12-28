// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"

static bool test_swift_cc_auto_select_and_builtin_strings(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/mach0/swift-main", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open swift-main");
	rz_core_bin_load(core, "bins/mach0/swift-main", UT64_MAX);

	// Verify Swift binary automatically selects `swift` calling convention
	const char *cc = rz_config_get(core->config, "analysis.cc");
	mu_assert_streq(cc, "swift", "swift CC auto-selected");
	mu_assert_streq(rz_analysis_cc_self(core->analysis, "swift"), "r13", "x86-64 swift self=r13");
	mu_assert_streq(rz_analysis_cc_error(core->analysis, "swift"), "r12", "x86-64 swift error=r12");

	// Analyze and recover Swift builtin string literal ("Hello World")
	rz_core_cmd0(core, "aaa");
	RzPVector *strs = rz_core_analysis_parse_swift_strings(core);
	mu_assert_notnull(strs, "parse_swift_strings");
	bool saw_hello = false;
	void **it;
	rz_pvector_foreach (strs, it) {
		const RzCoreSwiftString *s = *it;
		if (!s->is_small && RZ_STR_EQ(s->value, "Hello World")) {
			saw_hello = true;
		}
	}
	mu_assert_true(saw_hello, "recovered Swift builtin literal Hello World");
	rz_pvector_free(strs);

	char *out = rz_core_cmd_str(core, "aalS");
	mu_assert_notnull(out, "aalS output");
	mu_assert_notnull(strstr(out, "\"Hello World\""), "aalS lists Hello World");
	free(out);

	char *json = rz_core_cmd_str(core, "aalSj");
	mu_assert_notnull(json, "aalSj output");
	mu_assert_notnull(strstr(json, "\"Hello World\""), "aalSj contains Hello World");
	free(json);

	rz_core_free(core);
	mu_end;
}

static bool test_swift_strings_rebased_section_scan(void) {
	// Verify section fallback (without `aaa`) applies baddr_shift when binary is rebased (-B 0x200000000)
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/mach0/swift-main", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open swift-main");
	rz_core_bin_load(core, "bins/mach0/swift-main", 0x200000000ULL);

	RzPVector *strs = rz_core_analysis_parse_swift_strings(core);
	mu_assert_notnull(strs, "parse_swift_strings rebased");
	bool saw_hello = false;
	void **it;
	rz_pvector_foreach (strs, it) {
		const RzCoreSwiftString *s = *it;
		if (!s->is_small && RZ_STR_EQ(s->value, "Hello World")) {
			mu_assert("rebased call_addr >= 0x200000000", s->call_addr >= 0x200000000ULL);
			saw_hello = true;
		}
	}
	mu_assert_true(saw_hello, "recovered Hello World on rebased swift-main without aaa");
	rz_pvector_free(strs);

	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_swift_cc_auto_select_and_builtin_strings);
	mu_run_test(test_swift_strings_rebased_section_scan);
	return tests_passed != tests_run;
}

mu_main(all_tests)
