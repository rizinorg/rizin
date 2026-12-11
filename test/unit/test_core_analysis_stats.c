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

bool test_resolve_jumps_interrupt_and_dedup(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	// Map 64 bytes of x86-64 `ret` (0xc3) instructions.
	RzCoreFile *fh = rz_core_file_open(core, "malloc://64", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(fh, "malloc file");
	rz_io_map_new(core->io, fh->fd, RZ_PERM_RWX, 0, 0x1000, 64);
	ut8 code[64];
	memset(code, 0xc3, sizeof(code));
	rz_io_write_at(core->io, 0x1000, code, sizeof(code));
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	// Duplicate CALL xrefs from 0x1000 plus a DATA xref and a second CALL at 0x1010.
	rz_analysis_xrefs_set(core->analysis, 0x1000, 0x1020, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x1000, 0x1024, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x1008, 0x1028, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_analysis_xrefs_set(core->analysis, 0x1010, 0x102c, RZ_ANALYSIS_XREF_TYPE_CALL);

	// When already interrupted, resolve_jumps exits immediately without creating functions.
	rz_interrupt_break_push(core->intr, NULL, NULL);
	rz_interrupt_set_breaked(core->intr, true);
	rz_core_analysis_resolve_jumps(core);
	rz_interrupt_break_pop(core->intr);
	mu_assert_eq(rz_list_length(rz_analysis_function_list(core->analysis)), 0, "interrupted aaj creates no functions");

	// With analysis.timeout configured and not breaked, duplicate CALL xrefs resolve once and DATA is skipped.
	mu_assert_eq(rz_time_sec_to_msec(5), 5000, "5s -> 5000ms");
	mu_assert_eq(rz_time_sec_to_msec(UT64_MAX), UT64_MAX, "overflow saturates to UT64_MAX");
	rz_config_set_i(core->config, "analysis.timeout", 5);
	rz_core_analysis_resolve_jumps(core);
	mu_assert_eq(core->intr->timeout, 0, "locally armed timeout is cleared on exit");
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x1000), "fcn at 0x1000");
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x1010), "fcn at 0x1010");
	mu_assert_null(rz_analysis_get_function_at(core->analysis, 0x1008), "DATA xref ignored");

	// An outer caller's timeout must neither be clobbered nor cleared on exit.
	rz_interrupt_break_timeout(core->intr, 60);
	ut64 outer_timeout = core->intr->timeout;
	mu_assert_neq(outer_timeout, 0, "outer timeout armed");
	rz_core_analysis_resolve_jumps(core);
	mu_assert_eq(core->intr->timeout, outer_timeout, "outer timeout preserved");
	rz_interrupt_break_timeout(core->intr, 0);

	// Second pass hits the existing-function fast path cleanly.
	size_t fcns_after_first = rz_list_length(rz_analysis_function_list(core->analysis));
	rz_core_analysis_resolve_jumps(core);
	mu_assert_eq(rz_list_length(rz_analysis_function_list(core->analysis)), fcns_after_first, "idempotent aaj");

	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_stats_bounds);
	mu_run_test(test_resolve_jumps_interrupt_and_dedup);
	return tests_passed != tests_run;
}

mu_main(all_tests)
