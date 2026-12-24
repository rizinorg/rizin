// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "minunit.h"

bool test_stats_bounds(void) {
	RzCore *core = rz_core_new();

	rz_flag_set(core->flags, "peri", 7, 1);
	rz_flag_set(core->flags, "phery", -7, 1);
	rz_meta_set_string(core->analysis, RZ_META_TYPE_STRING, -0x23, "elephant talk");

	// low extreme
	RzCoreAnalysisStats *as = rz_core_analysis_get_stats(core, 0, 0xff, 0x20);
	mu_assert_notnull(as, "stats");
	mu_assert_eq(rz_vector_len(&as->blocks), 0x100 / 0x20, "blocks count");
	mu_assert_eq(((RzCoreAnalysisStatsItem *)rz_vector_index_ptr(&as->blocks, 0))->flags, 1, "flags");
	rz_core_analysis_stats_free(as);

	// high extreme
	as = rz_core_analysis_get_stats(core, -0x100, UT64_MAX, 0x20);
	mu_assert_notnull(as, "stats");
	mu_assert_eq(rz_vector_len(&as->blocks), 0x100 / 0x20, "blocks count");
	mu_assert_eq(((RzCoreAnalysisStatsItem *)rz_vector_index_ptr(&as->blocks, 7))->flags, 1, "flags");
	mu_assert_eq(((RzCoreAnalysisStatsItem *)rz_vector_index_ptr(&as->blocks, 7))->strings, 0, "strings");
	mu_assert_eq(((RzCoreAnalysisStatsItem *)rz_vector_index_ptr(&as->blocks, 6))->strings, 1, "strings");
	rz_core_analysis_stats_free(as);

	// entire range
	as = rz_core_analysis_get_stats(core, 0, UT64_MAX, 1ull << 61);
	mu_assert_notnull(as, "stats");
	mu_assert_eq(rz_vector_len(&as->blocks), 8, "blocks count");
	mu_assert_eq(((RzCoreAnalysisStatsItem *)rz_vector_index_ptr(&as->blocks, 7))->flags, 1, "flags");
	mu_assert_eq(((RzCoreAnalysisStatsItem *)rz_vector_index_ptr(&as->blocks, 7))->strings, 1, "strings");
	mu_assert_eq(((RzCoreAnalysisStatsItem *)rz_vector_index_ptr(&as->blocks, 6))->flags, 0, "flags");
	mu_assert_eq(((RzCoreAnalysisStatsItem *)rz_vector_index_ptr(&as->blocks, 6))->strings, 0, "strings");
	rz_core_analysis_stats_free(as);

	// not divisable
	as = rz_core_analysis_get_stats(core, 0, UT64_MAX, (1ull << 61) + 3);
	mu_assert_notnull(as, "stats");
	mu_assert_eq(rz_vector_len(&as->blocks), 8, "blocks count");
	mu_assert_eq(((RzCoreAnalysisStatsItem *)rz_vector_index_ptr(&as->blocks, 7))->flags, 1, "flags");
	mu_assert_eq(((RzCoreAnalysisStatsItem *)rz_vector_index_ptr(&as->blocks, 7))->strings, 1, "strings");
	mu_assert_eq(((RzCoreAnalysisStatsItem *)rz_vector_index_ptr(&as->blocks, 6))->flags, 0, "flags");
	mu_assert_eq(((RzCoreAnalysisStatsItem *)rz_vector_index_ptr(&as->blocks, 6))->strings, 0, "strings");
	rz_core_analysis_stats_free(as);

	rz_core_free(core);
	mu_end;
}

static bool test_auto_analysis_timeout(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set_bool(core->config, "scr.interactive", false);
	RzCoreFile *cf = rz_core_file_open(core, "malloc://32", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0, 32);

	// Positive timeout arms and disarms cleanly at finish:
	rz_config_set_integer(core->config, "analysis.timeout", 5);
	rz_core_perform_auto_analysis(core, RZ_CORE_ANALYSIS_SIMPLE);
	mu_assert_eq(core->intr->timeout, 0, "auto analysis disarms its own timeout");

	// Overflowing timeout clamps safely to ST32_MAX and disarms
	rz_config_set_integer(core->config, "analysis.timeout", (ut64)ST32_MAX);
	rz_core_perform_auto_analysis(core, RZ_CORE_ANALYSIS_SIMPLE);
	mu_assert_eq(core->intr->timeout, 0, "clamped timeout disarms at finish");

	// Pre-armed outer deadline is preserved across auto analysis
	rz_interrupt_break_timeout(core->intr, 60000);
	ut64 outer = core->intr->timeout;
	mu_assert_neq(outer, 0, "outer timeout armed");
	rz_config_set_integer(core->config, "analysis.timeout", 5);
	rz_core_perform_auto_analysis(core, RZ_CORE_ANALYSIS_SIMPLE);
	mu_assert_eq(core->intr->timeout, outer, "outer deadline preserved");
	rz_interrupt_break_timeout(core->intr, 0);

	// Pre-breaked interrupt aborts rz_core_analysis_everything() early
	rz_interrupt_break_push(core->intr, NULL, NULL);
	rz_interrupt_set_breaked(core->intr, true);
	mu_assert_false(rz_core_analysis_everything(core, false, NULL), "interrupted aaa returns false");
	rz_interrupt_break_pop(core->intr);

	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_stats_bounds);
	mu_run_test(test_auto_analysis_timeout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
