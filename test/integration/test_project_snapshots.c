// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_project.h>
#include "../unit/minunit.h"

static bool test_project_snapshots_tree_io_cache_and_persistence(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "bins/elf/ioli/crackme0x00", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open crackme0x00");
	rz_core_bin_load(core, "bins/elf/ioli/crackme0x00", UT64_MAX);
	rz_config_set_bool(core->config, "io.cache", true);
	rz_core_cmd0(core, "aa");

	RzList /*<RzAnalysisFunction *>*/ *fcns = rz_analysis_get_functions_in(core->analysis, core->offset);
	RzAnalysisFunction *fcn = fcns ? rz_list_first_val(fcns) : NULL;
	rz_list_free(fcns);
	ut64 target = fcn ? fcn->addr : core->offset;
	ut64 cmt_addr = target + 1;
	rz_core_seek(core, target, true);

	ut8 orig_bytes[4] = { 0 };
	mu_assert_true(rz_io_read_at_mapped(core->io, target, orig_bytes, sizeof(orig_bytes)), "read orig bytes");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, cmt_addr), "no initial comment at cmt_addr");

	// Empty PSu / PSU fail cleanly
	mu_assert_eq(rz_core_cmd0_rzshell(core, "PSu"), RZ_CMD_STATUS_ERROR, "PSu errors when empty");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "PSU"), RZ_CMD_STATUS_ERROR, "PSU errors when empty");

	// 1) Root snapshot "initial"
	char *out = rz_core_cmd_str(core, "PSc initial");
	mu_assert_notnull(out, "PSc initial");
	mu_assert_notnull(strstr(out, "#1"), "created snapshot #1");
	free(out);
	mu_assert_eq(rz_core_snapshot_current_id(core), 1, "current id is 1");

	// 2) Mutate analysis comment, flag, and io.cache bytes -> snapshot #2 "patched"
	rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, cmt_addr, "patched_state");
	rz_flag_set(core->flags, "snap_flag", target, 4);
	const ut8 patch1[4] = { 0x90, 0x90, 0x90, 0x90 };
	mu_assert_true(rz_io_write_at(core->io, target, patch1, sizeof(patch1)), "write patch1");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "PSc patched"), RZ_CMD_STATUS_OK, "PSc patched");
	mu_assert_eq(rz_core_snapshot_current_id(core), 2, "current id is 2");

	// 3) Dirty edits without taking a snapshot, then restore "initial" -> auto-saves dirty state as #3
	rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, cmt_addr, "dirty_uncommitted");
	const ut8 patch2[4] = { 0xcc, 0xcc, 0xcc, 0xcc };
	mu_assert_true(rz_io_write_at(core->io, target, patch2, sizeof(patch2)), "write patch2");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "PSr initial"), RZ_CMD_STATUS_OK, "PSr initial");
	mu_assert_eq(rz_core_snapshot_current_id(core), 1, "current id back to 1");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, cmt_addr), "comment reverted");
	mu_assert_null(rz_flag_get(core->flags, "snap_flag"), "flag reverted");
	ut8 cur_bytes[4] = { 0 };
	mu_assert_true(rz_io_read_at_mapped(core->io, target, cur_bytes, sizeof(cur_bytes)), "read reverted bytes");
	mu_assert_memeq(cur_bytes, orig_bytes, sizeof(orig_bytes), "io.cache bytes reverted to original");

	// Verify auto-save snapshot #3 captured the dirty state
	RzPVector *list = rz_core_snapshot_list(core);
	mu_assert_eq(rz_pvector_len(list), 3, "3 snapshots after dirty auto-save");
	RzCoreSnapshotInfo *s3 = rz_pvector_at(list, 2);
	mu_assert_eq(s3->id, 3, "auto-save id is 3");
	mu_assert_eq(s3->parent_id, 2, "auto-save parent is 2");
	mu_assert_notnull(strstr(s3->desc, "auto: before restore #1"), "auto-save desc");
	rz_pvector_free(list);

	// 4) Create sibling branch from #1 ("alt_branch") and restore #2 ("patched") without losing branch
	mu_assert_eq(rz_core_cmd0_rzshell(core, "PSc alt_branch"), RZ_CMD_STATUS_OK, "PSc alt_branch");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "PSr patched"), RZ_CMD_STATUS_OK, "PSr patched");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, cmt_addr), "patched_state", "patched comment restored");
	mu_assert_true(rz_io_read_at_mapped(core->io, target, cur_bytes, sizeof(cur_bytes)), "read patched bytes");
	mu_assert_memeq(cur_bytes, patch1, sizeof(patch1), "io.cache patch1 restored");

	// 5) Exercise PSl / PSlj / PSlt outputs
	char *tree_out = rz_core_cmd_str(core, "PSl");
	mu_assert_notnull(tree_out, "PSl output");
	mu_assert_notnull(strstr(tree_out, "alt_branch"), "tree lists alt_branch");
	free(tree_out);
	char *json_out = rz_core_cmd_str(core, "PSlj");
	mu_assert_notnull(json_out, "PSlj output");
	mu_assert_notnull(strstr(json_out, "\"parent_id\""), "json has parent_id");
	mu_assert_notnull(strstr(json_out, "\"patched\""), "json has patched");
	free(json_out);
	char *tbl_out = rz_core_cmd_str(core, "PSlt");
	mu_assert_notnull(tbl_out, "PSlt output");
	mu_assert_notnull(strstr(tbl_out, "description"), "table has header");
	free(tbl_out);

	// 6) Delete snapshot #2 -> child #3 re-parents to #1
	mu_assert_eq(rz_core_cmd0_rzshell(core, "PS- 2"), RZ_CMD_STATUS_OK, "PS- 2");
	mu_assert_eq(rz_core_snapshot_current_id(core), 1, "current id re-parented to 1");
	list = rz_core_snapshot_list(core);
	mu_assert_eq(rz_pvector_len(list), 3, "3 snapshots remain after deleting #2");
	bool found_reparented = false;
	void **it;
	rz_pvector_foreach (list, it) {
		RzCoreSnapshotInfo *info = *it;
		if (info->id == 3 && info->parent_id == 1) {
			found_reparented = true;
		}
	}
	mu_assert_true(found_reparented, "child #3 re-parented to #1");
	rz_pvector_free(list);

	// 7) Exercise PSu / PSU CLI undo & redo
	mu_assert_true(rz_core_analysis_undo_checkpoint(core, "cli_undo"), "checkpoint for PSu");
	rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, cmt_addr, "before_cli_undo");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "PSu"), RZ_CMD_STATUS_OK, "PSu succeeds");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, cmt_addr), "patched_state", "PSu rolled back");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "PSU"), RZ_CMD_STATUS_OK, "PSU succeeds");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, cmt_addr), "before_cli_undo", "PSU re-applied");

	// 8) Persist project + sidecar <prj>.snaps/ and reload into a fresh RzCore
	char *tmp_prj = rz_file_temp("rz_snap_prj");
	mu_assert_notnull(tmp_prj, "tmp_prj");
	char *save_cmd = rz_str_newf("Ps %s", tmp_prj);
	mu_assert_eq(rz_core_cmd0_rzshell(core, save_cmd), RZ_CMD_STATUS_OK, "Ps saves project + snapshots");
	free(save_cmd);

	RzCore *core2 = rz_core_new();
	mu_assert_notnull(core2, "core2");
	RzSerializeResultInfo *res = rz_serialize_result_info_new();
	mu_assert_eq(rz_project_load_file(core2, tmp_prj, true, res), RZ_PROJECT_ERR_SUCCESS, "reload project with sidecar snaps");
	rz_serialize_result_info_free(res);

	list = rz_core_snapshot_list(core2);
	mu_assert_eq(rz_pvector_len(list), 3, "reloaded core has 3 persisted snapshots");
	rz_pvector_free(list);
	// Restore auto-saved snapshot #3 on reloaded core -> recovers dirty_uncommitted comment, 0xcc patch, and refreshes core->block
	rz_core_seek(core2, target + 8, true);
	mu_assert_eq(rz_core_cmd0_rzshell(core2, "PSr 3"), RZ_CMD_STATUS_OK, "restore persisted snapshot #3");
	mu_assert_streq(rz_meta_get_string(core2->analysis, RZ_META_TYPE_COMMENT, cmt_addr), "dirty_uncommitted", "persisted comment restored");
	mu_assert_true(rz_io_read_at_mapped(core2->io, target, cur_bytes, sizeof(cur_bytes)), "read persisted patch2");
	mu_assert_memeq(cur_bytes, patch2, sizeof(patch2), "persisted io.cache patch2 restored");
	// Verify core->block matches live IO bytes at restored core2->offset
	ut8 live_block[8] = { 0 };
	mu_assert_true(rz_io_read_at_mapped(core2->io, core2->offset, live_block, sizeof(live_block)), "read live bytes at restored offset");
	mu_assert_memeq(core2->block, live_block, sizeof(live_block), "core->block refreshed after snapshot restore");

	// Cross-session ID monotonicity: new snapshot after reload gets ID > max loaded ID (4)
	ut32 next_sid = rz_core_snapshot_create(core2, "post_reload");
	mu_assert_true(next_sid > 4, "cross-session snapshot ID advances past max loaded ID");

	// Loading a project without a .snaps/ sidecar must clear stale snapshots from the prior project
	char *tmp_prj_plain = rz_file_temp("rz_snap_plain");
	mu_assert_notnull(tmp_prj_plain, "tmp_prj_plain");
	RzCore *core_plain = rz_core_new();
	mu_assert_notnull(core_plain, "core_plain");
	RzCoreFile *cf_plain = rz_core_file_open(core_plain, "bins/elf/ioli/crackme0x00", RZ_PERM_R, 0);
	mu_assert_notnull(cf_plain, "open plain crackme");
	rz_core_bin_load(core_plain, NULL, UT64_MAX);
	mu_assert_eq(rz_project_save_file(core_plain, tmp_prj_plain, false), RZ_PROJECT_ERR_SUCCESS, "save plain project");
	rz_core_free(core_plain);

	res = rz_serialize_result_info_new();
	mu_assert_eq(rz_project_load_file(core2, tmp_prj_plain, true, res), RZ_PROJECT_ERR_SUCCESS, "load plain project over snapshot core");
	rz_serialize_result_info_free(res);
	list = rz_core_snapshot_list(core2);
	mu_assert_eq(rz_pvector_len(list), 0, "loading project without snapshots clears prior snapshots");
	rz_pvector_free(list);
	rz_file_rm(tmp_prj_plain);
	free(tmp_prj_plain);

	// Invalid restore/delete return error
	mu_assert_eq(rz_core_cmd0_rzshell(core2, "PSr nonexistent_snap"), RZ_CMD_STATUS_ERROR, "PSr invalid errors");
	mu_assert_eq(rz_core_cmd0_rzshell(core2, "PS- nonexistent_snap"), RZ_CMD_STATUS_ERROR, "PS- invalid errors");
	rz_core_free(core2);

	// Clean up sidecar directory and project file
	char *snaps_dir = rz_str_newf("%s.snaps", tmp_prj);
	if (snaps_dir) {
		char *idx_p = rz_file_path_join(snaps_dir, "index.sdb");
		if (idx_p) {
			rz_file_rm(idx_p);
			free(idx_p);
		}
		for (ut32 i = 1; i <= 6; i++) {
			char n[32];
			char *bp = rz_file_path_join(snaps_dir, rz_strf(n, "%u.rzdb", i));
			if (bp) {
				rz_file_rm(bp);
				free(bp);
			}
		}
		rz_file_rm(snaps_dir);
		free(snaps_dir);
	}
	rz_file_rm(tmp_prj);
	free(tmp_prj);
	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_project_snapshots_tree_io_cache_and_persistence);
	return tests_passed != tests_run;
}

mu_main(all_tests)
