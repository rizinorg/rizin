// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_project.h>

RZ_IPI RzCmdStatus rz_project_save_handler(RzCore *core, int argc, const char **argv) {
	const char *file;
	if (argc == 1) {
		file = rz_config_get(core->config, "prj.file");
		if (RZ_STR_ISEMPTY(file)) {
			RZ_LOG_ERROR("core: There is no project file associated with the current session yet.\n"
				     "Specify the file explicitly as `Ps <file.rzdb>` or set it manually with `e prj.file=<project-path>`.\n");
			return RZ_CMD_STATUS_ERROR;
		}
	} else { // argc == 2 checked by the shell
		file = argv[1];
	}
	bool compress = rz_config_get_b(core->config, "prj.compress");
	RzProjectErr err = rz_project_save_file(core, file, compress);
	if (err != RZ_PROJECT_ERR_SUCCESS) {
		RZ_LOG_ERROR("core: Failed to save project to file %s: %s\n", file, rz_project_err_message(err));
		return RZ_CMD_STATUS_ERROR;
	}
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_project_open_handler(RzCore *core, int argc, const char **argv) {
	return rz_core_project_load_for_cli(core, argv[1], true) ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR;
}

RZ_IPI RzCmdStatus rz_project_open_no_bin_io_handler(RzCore *core, int argc, const char **argv) {
	return rz_core_project_load_for_cli(core, argv[1], false) ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR;
}

RZ_IPI RzCmdStatus rz_project_snapshot_create_handler(RzCore *core, int argc, const char **argv) {
	const char *desc = argc > 1 ? argv[1] : NULL;
	ut32 id = rz_core_snapshot_create(core, desc);
	if (id == 0) {
		RZ_LOG_ERROR("core: Failed to create database snapshot.\n");
		return RZ_CMD_STATUS_ERROR;
	}
	rz_cons_printf(core->cons, "Snapshot #%u created.\n", id);
	return RZ_CMD_STATUS_OK;
}

static void print_snapshot_tree_node(RzCore *core, const RzPVector /*<RzCoreSnapshotInfo *>*/ *list, ut32 parent_id, int depth) {
	void **it;
	rz_pvector_foreach (list, it) {
		const RzCoreSnapshotInfo *info = *it;
		if (info->parent_id != parent_id) {
			continue;
		}
		for (int i = 0; i < depth; i++) {
			rz_cons_print(core->cons, "  ");
		}
		rz_cons_printf(core->cons, "%s #%u  0x%" PFMT64x "  (%" PFMTSZu " B)  %s\n",
			info->is_current ? "*" : " ",
			info->id, info->offset, info->compressed_size,
			info->desc ? info->desc : "");
		print_snapshot_tree_node(core, list, info->id, depth + 1);
	}
}

RZ_IPI RzCmdStatus rz_project_snapshot_list_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	RzPVector *list = rz_core_snapshot_list(core);
	if (!list) {
		return RZ_CMD_STATUS_ERROR;
	}
	if (state->mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = state->d.pj;
		pj_a(pj);
		void **it;
		rz_pvector_foreach (list, it) {
			const RzCoreSnapshotInfo *info = *it;
			pj_o(pj);
			pj_kn(pj, "id", info->id);
			pj_kn(pj, "parent_id", info->parent_id);
			pj_kn(pj, "timestamp", info->timestamp);
			pj_kn(pj, "offset", info->offset);
			pj_kn(pj, "compressed_size", info->compressed_size);
			pj_kb(pj, "current", info->is_current);
			pj_ks(pj, "description", info->desc ? info->desc : "");
			pj_end(pj);
		}
		pj_end(pj);
	} else if (state->mode == RZ_OUTPUT_MODE_TABLE) {
		RzTable *t = state->d.t;
		rz_table_set_columnsf(t, "snnxxns", "cur", "id", "parent", "offset", "digest", "bytes", "description");
		void **it;
		rz_pvector_foreach (list, it) {
			const RzCoreSnapshotInfo *info = *it;
			rz_table_add_rowf(t, "snnxxns",
				info->is_current ? "*" : "",
				(ut64)info->id, (ut64)info->parent_id,
				info->offset, info->digest,
				(ut64)info->compressed_size,
				info->desc ? info->desc : "");
		}
	} else {
		print_snapshot_tree_node(core, list, 0, 0);
	}
	rz_pvector_free(list);
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_project_snapshot_restore_handler(RzCore *core, int argc, const char **argv) {
	if (!rz_core_snapshot_restore(core, argv[1], true)) {
		RZ_LOG_ERROR("core: Failed to restore snapshot '%s'.\n", argv[1]);
		return RZ_CMD_STATUS_ERROR;
	}
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_project_snapshot_delete_handler(RzCore *core, int argc, const char **argv) {
	if (!rz_core_snapshot_delete(core, argv[1])) {
		RZ_LOG_ERROR("core: Failed to delete snapshot '%s'.\n", argv[1]);
		return RZ_CMD_STATUS_ERROR;
	}
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_project_snapshot_undo_handler(RzCore *core, int argc, const char **argv) {
	if (!rz_core_analysis_undo(core)) {
		RZ_LOG_ERROR("core: No analysis undo checkpoint available.\n");
		return RZ_CMD_STATUS_ERROR;
	}
	return RZ_CMD_STATUS_OK;
}

RZ_IPI RzCmdStatus rz_project_snapshot_redo_handler(RzCore *core, int argc, const char **argv) {
	if (!rz_core_analysis_redo(core)) {
		RZ_LOG_ERROR("core: No analysis redo checkpoint available.\n");
		return RZ_CMD_STATUS_ERROR;
	}
	return RZ_CMD_STATUS_OK;
}
