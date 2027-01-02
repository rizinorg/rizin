// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_analysis.h>
#include <analysis_private.h>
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

static ut64 g_observed_timeout = 0;
static size_t g_fcn_new_calls = 0;
static size_t g_read_2000 = 0;
static int (*g_orig_on_fcn_new)(RzAnalysis *, void *, RzAnalysisFunction *) = NULL;
static bool (*g_orig_read_at)(RzIO *, ut64, ut8 *, size_t) = NULL;

static int resolve_jumps_on_fcn_new(RzAnalysis *analysis, void *user, RzAnalysisFunction *fcn) {
	RzCore *core = user;
	if (core && core->intr) {
		g_observed_timeout = core->intr->timeout;
		g_fcn_new_calls++;
	}
	return g_orig_on_fcn_new ? g_orig_on_fcn_new(analysis, user, fcn) : 0;
}

static bool resolve_jumps_read_at(RzIO *io, ut64 addr, ut8 *buf, size_t len) {
	if (addr == 0x2000) {
		g_read_2000++;
	}
	return g_orig_read_at(io, addr, buf, len);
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
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);

	// Pre-create a function at 0x1030 and clear its flag to prove interrupted aaj exits
	// before calling rz_core_analysis_function_add() (which re-flags all functions).
	RzAnalysisFunction *existing = rz_analysis_create_function(
		core->analysis, "fcn_existing", 0x1030, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(existing, "existing fcn");
	rz_flag_unset_all_off(core->flags, 0x1030);
	mu_assert_null(rz_flag_get_at(core->flags, 0x1030, false), "existing flag cleared");

	// Map 16 bytes of invalid x86-64 bytes (0xff) at 0x2000 so rz_core_analysis_function_add()
	// fails to keep a function there, allowing us to verify RzSetU visited deduplication.
	RzCoreFile *fh_bad = rz_core_file_open(core, "malloc://16", RZ_PERM_RWX, 0x2000);
	mu_assert_notnull(fh_bad, "malloc bad file");
	rz_io_map_new(core->io, fh_bad->fd, RZ_PERM_RWX, 0, 0x2000, 16);
	ut8 bad_code[16];
	memset(bad_code, 0xff, sizeof(bad_code));
	rz_io_write_at(core->io, 0x2000, bad_code, sizeof(bad_code));

	// Duplicate CALL xrefs from 0x1000 and from unanalyzable 0x2000, plus a DATA xref and a CALL at 0x1010.
	rz_analysis_xrefs_set(core->analysis, 0x1000, 0x1020, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x1000, 0x1024, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x2000, 0x1020, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x2000, 0x1024, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x1008, 0x1028, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_analysis_xrefs_set(core->analysis, 0x1010, 0x102c, RZ_ANALYSIS_XREF_TYPE_CALL);

	// When already interrupted, resolve_jumps exits before invoking rz_core_analysis_function_add().
	rz_interrupt_break_push(core->intr, NULL, NULL);
	rz_interrupt_set_breaked(core->intr, true);
	rz_core_analysis_resolve_jumps(core);
	rz_interrupt_break_pop(core->intr);
	mu_assert_eq(rz_list_length(rz_analysis_function_list(core->analysis)), 1, "interrupted aaj creates no new functions");
	mu_assert_null(rz_flag_get_at(core->flags, 0x1030, false), "interrupted aaj skipped function_add re-flagging");

	// Observe core->intr->timeout and prove duplicate unanalyzable CALL xrefs are deduplicated via visited.
	g_observed_timeout = 0;
	g_fcn_new_calls = 0;
	g_read_2000 = 0;
	RzAnalysisCallbacks *cb = rz_analysis_get_callbacks(core->analysis);
	g_orig_on_fcn_new = cb->on_fcn_new;
	cb->on_fcn_new = resolve_jumps_on_fcn_new;
	g_orig_read_at = core->analysis->iob.read_at;
	core->analysis->iob.read_at = resolve_jumps_read_at;

	rz_config_set_integer(core->config, "analysis.timeout", 5);
	rz_core_analysis_resolve_jumps(core);
	core->analysis->iob.read_at = g_orig_read_at;
	cb->on_fcn_new = g_orig_on_fcn_new;
	mu_assert_null(rz_analysis_get_function_at(core->analysis, 0x2000), "unanalyzable 0x2000 creates no kept function");
	mu_assert_eq(g_read_2000, 1, "duplicate unanalyzable CALL xrefs attempted only once via visited");
	mu_assert_true(g_fcn_new_calls >= 2, "on_fcn_new observed during resolve_jumps");
	mu_assert_neq(g_observed_timeout, 0, "timeout deadline was set during resolve_jumps");
	mu_assert_eq(core->intr->timeout, 0, "locally set timeout is cleared on exit");
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x1000), "fcn at 0x1000");
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x1010), "fcn at 0x1010");
	mu_assert_null(rz_analysis_get_function_at(core->analysis, 0x1008), "DATA xref ignored");

	// Tighter local timeout restores outer timeout and does not leak is_breaked to outer break frame.
	rz_interrupt_break_push(core->intr, NULL, NULL);
	rz_interrupt_break_timeout(core->intr, (int)rz_time_sec_to_msec(60));
	ut64 outer_timeout = core->intr->timeout;
	mu_assert_neq(outer_timeout, 0, "outer timeout set");
	rz_config_set_integer(core->config, "analysis.timeout", 5);
	rz_core_analysis_resolve_jumps(core);
	mu_assert_eq(core->intr->timeout, outer_timeout, "outer timeout preserved");
	mu_assert_false(core->intr->is_breaked, "outer break frame not poisoned");
	rz_interrupt_break_timeout(core->intr, 0);
	rz_interrupt_break_pop(core->intr);

	// Second pass hits the existing-function fast path cleanly.
	size_t fcns_after_first = rz_list_length(rz_analysis_function_list(core->analysis));
	rz_core_analysis_resolve_jumps(core);
	mu_assert_eq(rz_list_length(rz_analysis_function_list(core->analysis)), fcns_after_first, "idempotent aaj");

	rz_core_free(core);
	mu_end;
}

bool test_resolve_jumps_timeout_zero_and_expiry(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	// Map 64 bytes of x86-64 `ret` (0xc3) instructions.
	RzCoreFile *fh = rz_core_file_open(core, "malloc://64", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(fh, "malloc file");
	rz_io_map_new(core->io, fh->fd, RZ_PERM_RWX, 0, 0x1000, 64);
	ut8 code[64];
	memset(code, 0xc3, sizeof(code));
	rz_io_write_at(core->io, 0x1000, code, sizeof(code));
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);

	g_observed_timeout = UT64_MAX;
	g_fcn_new_calls = 0;
	RzAnalysisCallbacks *cb = rz_analysis_get_callbacks(core->analysis);
	g_orig_on_fcn_new = cb->on_fcn_new;
	cb->on_fcn_new = resolve_jumps_on_fcn_new;

	// With analysis.timeout=0, resolve_jumps resolves CALL xrefs without setting a deadline.
	rz_analysis_xrefs_set(core->analysis, 0x1000, 0x1020, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_config_set_integer(core->config, "analysis.timeout", 0);
	rz_core_analysis_resolve_jumps(core);
	mu_assert_eq(g_observed_timeout, 0, "timeout=0 leaves deadline unset during resolve_jumps");
	mu_assert_eq(core->intr->timeout, 0, "timeout=0 leaves deadline unset on exit");
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x1000), "fcn at 0x1000 resolved with timeout=0");

	// Oversized analysis.timeout clamps cleanly to ST32_MAX while active and is cleared on exit.
	g_observed_timeout = 0;
	rz_analysis_xrefs_set(core->analysis, 0x1008, 0x1022, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_config_set_integer(core->config, "analysis.timeout", UT64_MAX);
	rz_core_analysis_resolve_jumps(core);
	cb->on_fcn_new = g_orig_on_fcn_new;
	mu_assert_neq(g_observed_timeout, 0, "clamped UT64_MAX timeout is active during resolve_jumps");
	mu_assert_eq(core->intr->timeout, 0, "clamped timeout is cleared on exit");

	// An expired short timeout interrupts resolve_jumps before analyzing new CALL xrefs.
	rz_analysis_xrefs_set(core->analysis, 0x1010, 0x1024, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_config_set_integer(core->config, "analysis.timeout", 0);
	rz_interrupt_break_timeout(core->intr, 10);
	rz_sys_usleep(50000);
	rz_core_analysis_resolve_jumps(core);
	mu_assert_null(rz_analysis_get_function_at(core->analysis, 0x1010), "expired timeout stops aaj before 0x1010");
	mu_assert_eq(core->intr->timeout, 0, "expired timeout deadline cleared");

	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_stats_bounds);
	mu_run_test(test_auto_analysis_timeout);
	mu_run_test(test_resolve_jumps_interrupt_and_dedup);
	mu_run_test(test_resolve_jumps_timeout_zero_and_expiry);
	return tests_passed != tests_run;
}

mu_main(all_tests)
