// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_project.h>
#include "../unit/minunit.h"

static bool test_analysis_undo_and_incremental_rzdb(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	RzCoreFile *cf = rz_core_file_open(core, "bins/elf/ioli/crackme0x00", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open crackme0x00");
	rz_core_bin_load(core, NULL, UT64_MAX);
	rz_core_analysis_all(core);

	RzAnalysisFunction *fcn = rz_list_first_val(rz_analysis_function_list(core->analysis));
	mu_assert_notnull(fcn, "has analyzed function");
	const ut64 fcn_addr = fcn->addr;
	const ut64 cmt_addr = fcn_addr + 0x10000;
	char *orig_name = rz_str_dup(fcn->name);

	// Empty undo/redo returns false
	mu_assert_eq(rz_core_analysis_undo_count(core), 0u, "initial undo count");
	mu_assert_eq(rz_core_analysis_redo_count(core), 0u, "initial redo count");
	mu_assert_false(rz_core_analysis_undo(core), "undo on empty returns false");
	mu_assert_false(rz_core_analysis_redo(core), "redo on empty returns false");

	// Checkpoint before mutations (seek to fcn_addr + 4 after checkpoint to verify block refresh on undo/redo)
	rz_core_seek(core, fcn_addr, true);
	ut8 expected_block0[16];
	memcpy(expected_block0, core->block, sizeof(expected_block0));
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, cmt_addr), "no initial comment at cmt_addr");
	mu_assert_true(rz_core_analysis_undo_checkpoint(core, "before_edits"), "checkpoint 1");
	mu_assert_eq(rz_core_analysis_undo_count(core), 1u, "undo count == 1");

	// Mutate analysis: rename function, add comment, add flag, and seek away
	rz_core_seek(core, fcn_addr + 8, true);
	ut8 expected_block8[16];
	memcpy(expected_block8, core->block, sizeof(expected_block8));
	mu_assert_true(rz_analysis_function_rename(fcn, "custom_renamed_fcn"), "rename fcn");
	rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, cmt_addr, "undo_test_comment");
	rz_flag_set(core->flags, "custom_undo_flag", fcn_addr, 4);

	// Undo restores original name, removes comment and flag, and refreshes core->block
	mu_assert_true(rz_core_analysis_undo(core), "undo succeeds");
	mu_assert_eq(core->offset, fcn_addr, "offset restored on undo");
	mu_assert_memeq(core->block, expected_block0, sizeof(expected_block0), "core->block refreshed on undo");
	mu_assert_eq(rz_core_analysis_undo_count(core), 0u, "undo count == 0 after undo");
	mu_assert_eq(rz_core_analysis_redo_count(core), 1u, "redo count == 1 after undo");

	RzAnalysisFunction *restored = rz_analysis_get_function_at(core->analysis, fcn_addr);
	mu_assert_notnull(restored, "function still exists after undo");
	mu_assert_streq(restored->name, orig_name, "original function name restored");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, cmt_addr), "comment removed on undo");
	mu_assert_null(rz_flag_get(core->flags, "custom_undo_flag"), "flag removed on undo");

	// Redo re-applies mutations and refreshes core->block
	mu_assert_true(rz_core_analysis_redo(core), "redo succeeds");
	mu_assert_eq(core->offset, fcn_addr + 8, "offset restored on redo");
	mu_assert_memeq(core->block, expected_block8, sizeof(expected_block8), "core->block refreshed on redo");
	mu_assert_eq(rz_core_analysis_undo_count(core), 1u, "undo count == 1 after redo");
	mu_assert_eq(rz_core_analysis_redo_count(core), 0u, "redo count == 0 after redo");
	restored = rz_analysis_get_function_at(core->analysis, fcn_addr);
	mu_assert_notnull(restored, "function exists after redo");
	mu_assert_streq(restored->name, "custom_renamed_fcn", "renamed function restored on redo");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, cmt_addr), "undo_test_comment", "comment restored on redo");
	mu_assert_notnull(rz_flag_get(core->flags, "custom_undo_flag"), "flag restored on redo");

	// Clear resets both stacks
	rz_core_analysis_undo_clear(core);
	mu_assert_eq(rz_core_analysis_undo_count(core), 0u, "undo count cleared");
	mu_assert_eq(rz_core_analysis_redo_count(core), 0u, "redo count cleared");

	// Incremental & atomic .rzdb save
	char *tmp_prj = NULL;
	int fd = rz_file_mkstemp("rzdb_inc", &tmp_prj);
	mu_assert_neq(fd, -1, "mkstemp project path");
	close(fd);
	rz_file_rm(tmp_prj);

	bool skipped = true;
	mu_assert_eq(rz_project_save_file_incremental(core, tmp_prj, true, &skipped), RZ_PROJECT_ERR_SUCCESS, "first compressed save");
	mu_assert_false(skipped, "first save must write file");
	mu_assert_true(rz_file_exists(tmp_prj), "project file exists");

	// Immediate second save with unchanged state skips rewrite
	mu_assert_eq(rz_project_save_file_incremental(core, tmp_prj, true, &skipped), RZ_PROJECT_ERR_SUCCESS, "second compressed save");
	mu_assert_true(skipped, "unchanged state skips rewrite");

	// Switching compression mode (true -> false -> true) on unchanged state must NOT skip rewrite
	mu_assert_eq(rz_project_save_file_incremental(core, tmp_prj, false, &skipped), RZ_PROJECT_ERR_SUCCESS, "switch to uncompressed save");
	mu_assert_false(skipped, "compression flip to uncompressed must rewrite");
	mu_assert_false(rz_file_is_deflated(tmp_prj), "file is now uncompressed");
	mu_assert_eq(rz_project_save_file_incremental(core, tmp_prj, true, &skipped), RZ_PROJECT_ERR_SUCCESS, "switch back to compressed save");
	mu_assert_false(skipped, "compression flip to compressed must rewrite");
	mu_assert_true(rz_file_is_deflated(tmp_prj), "file is now compressed");

	// Mutate comment -> next save rewrites
	rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, cmt_addr, "updated_comment");
	mu_assert_eq(rz_project_save_file_incremental(core, tmp_prj, false, &skipped), RZ_PROJECT_ERR_SUCCESS, "third uncompressed save");
	mu_assert_false(skipped, "dirty state rewrites file");

	// Reload saved project into a core with pre-existing undo history & incremental save state:
	// loading a new project must clear stale undo/redo stacks and last_prj_save_* metadata.
	RzCore *core2 = rz_core_new();
	mu_assert_notnull(core2, "core2");
	mu_assert_true(rz_core_analysis_undo_checkpoint(core2, "stale_cp"), "pre-load checkpoint");
	mu_assert_eq(rz_core_analysis_undo_count(core2), 1u, "pre-load undo count == 1");
	core2->last_prj_save_hash = 0x12345678ULL;
	core2->last_prj_save_path = rz_str_dup("/tmp/stale_prj.rzdb");
	RzSerializeResultInfo *res = rz_serialize_result_info_new();
	mu_assert_eq(rz_project_load_file(core2, tmp_prj, true, res), RZ_PROJECT_ERR_SUCCESS, "reload project");
	mu_assert_streq(rz_meta_get_string(core2->analysis, RZ_META_TYPE_COMMENT, cmt_addr), "updated_comment", "reloaded comment matches");
	mu_assert_eq(rz_core_analysis_undo_count(core2), 0u, "project load clears stale undo stack");
	mu_assert_eq(rz_core_analysis_redo_count(core2), 0u, "project load clears stale redo stack");
	mu_assert_eq(core2->last_prj_save_hash, 0u, "project load clears last_prj_save_hash");
	mu_assert_null(core2->last_prj_save_path, "project load clears last_prj_save_path");
	rz_serialize_result_info_free(res);
	rz_core_free(core2);

	rz_file_rm(tmp_prj);
	free(tmp_prj);
	free(orig_name);
	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_analysis_undo_and_incremental_rzdb);
	return tests_passed != tests_run;
}

mu_main(all_tests)
