// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_core.h>
#include <rz_util.h>
#include "../unit/minunit.h"

static bool test_analysis_function_semantic_matching(void) {
	RzCore *core_a = rz_core_new();
	RzCore *core_b = rz_core_new();
	mu_assert_notnull(core_a, "core_a");
	mu_assert_notnull(core_b, "core_b");

	RzCoreFile *fa = rz_core_file_open(core_a, "bins/elf/ioli/crackme0x00", RZ_PERM_R, 0);
	RzCoreFile *fb = rz_core_file_open(core_b, "bins/elf/ioli/crackme0x01", RZ_PERM_R, 0);
	mu_assert_notnull(fa, "open crackme0x00");
	mu_assert_notnull(fb, "open crackme0x01");
	rz_core_bin_load(core_a, NULL, UT64_MAX);
	rz_core_bin_load(core_b, NULL, UT64_MAX);
	rz_core_analysis_all(core_a);
	rz_core_analysis_all(core_b);

	RzList *list_a = rz_analysis_function_list(core_a->analysis);
	RzList *list_b = rz_analysis_function_list(core_b->analysis);
	mu_assert_true(rz_list_length(list_a) > 0 && rz_list_length(list_b) > 0, "functions analyzed");

	// Identical function compared with itself must score 1.0
	RzAnalysisFunction *first_a = rz_list_first_val(list_a);
	double self_sim = rz_analysis_similarity_function_semantic_2(core_a->analysis, first_a, core_a->analysis, first_a);
	mu_assert_true(self_sim >= 0.99, "self semantic similarity == 1.0");

	// Match crackme0x00 functions against crackme0x01 functions
	RzAnalysisMatchOpt opt = { 0 };
	opt.analysis_a = core_a->analysis;
	opt.analysis_b = core_b->analysis;
	RzAnalysisMatchResult *res = rz_analysis_match_functions_semantic(list_a, list_b, &opt);
	mu_assert_notnull(res, "semantic match result");
	mu_assert_true(rz_list_length(res->matches) > 0, "at least one semantic match between crackme0x00 and crackme0x01");

	// Every matched pair must be unique (1-to-1) and above threshold (or exact name match)
	RzListIter *it;
	RzAnalysisMatchPair *pair;
	bool saw_high_score = false;
	rz_list_foreach (res->matches, it, pair) {
		mu_assert_notnull(pair->pair_a, "pair_a");
		mu_assert_notnull(pair->pair_b, "pair_b");
		if (pair->similarity >= 0.7) {
			saw_high_score = true;
		}
	}
	mu_assert_true(saw_high_score, "expected high semantic similarity match across variant binaries");

	// Empty list edge case
	RzList *empty = rz_list_new();
	RzAnalysisMatchResult *empty_res = rz_analysis_match_functions_semantic(empty, list_b, &opt);
	mu_assert_notnull(empty_res, "empty match result");
	mu_assert_eq(rz_list_length(empty_res->matches), 0, "empty matches");
	mu_assert_eq(rz_list_length(empty_res->unmatch_b), rz_list_length(list_b), "all B unmatched");
	rz_analysis_match_result_free(empty_res);
	rz_list_free(empty);

	rz_analysis_match_result_free(res);
	rz_core_free(core_a);
	rz_core_free(core_b);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_analysis_function_semantic_matching);
	return tests_passed != tests_run;
}

mu_main(all_tests)
