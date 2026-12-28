// SPDX-FileCopyrightText: 2020-2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_project.h>

#define RZ_PROJECT_KEY_TYPE    "type"
#define RZ_PROJECT_KEY_VERSION "version"

#define RZ_PROJECT_TYPE "rizin rz-db project"

RZ_API RZ_NONNULL const char *rz_project_err_message(RzProjectErr err) {
	switch (err) {
	case RZ_PROJECT_ERR_SUCCESS:
		return "success";
	case RZ_PROJECT_ERR_FILE:
		return "file access error";
	case RZ_PROJECT_ERR_INVALID_TYPE:
		return "invalid file type";
	case RZ_PROJECT_ERR_INVALID_VERSION:
		return "invalid project version";
	case RZ_PROJECT_ERR_NEWER_VERSION:
		return "newer project version";
	case RZ_PROJECT_ERR_INVALID_CONTENTS:
		return "invalid content encountered";
	case RZ_PROJECT_ERR_MIGRATION_FAILED:
		return "migration failed";
	case RZ_PROJECT_ERR_COMPRESSION_FAILED:
		return "project file compression failed";
	case RZ_PROJECT_ERR_UNKNOWN:
		break;
	}
	return "unknown error";
}

RZ_API RzProjectErr rz_project_save(RzCore *core, RzProject *prj, const char *file) {
	char projver[32];
	sdb_set(prj, RZ_PROJECT_KEY_TYPE, RZ_PROJECT_TYPE);
	sdb_set(prj, RZ_PROJECT_KEY_VERSION, rz_strf(projver, "%u", RZ_PROJECT_VERSION));
	rz_serialize_core_save(sdb_ns(prj, "core", true), core, file);
	return RZ_PROJECT_ERR_SUCCESS;
}

static ut64 project_file_fnv1a(RZ_NONNULL const char *path) {
	size_t sz = 0;
	char *data = rz_file_slurp(path, &sz);
	if (!data) {
		return 0;
	}
	ut64 h = 14695981039346656037ULL;
	for (size_t i = 0; i < sz; i++) {
		h ^= (ut8)data[i];
		h *= 1099511628211ULL;
	}
	free(data);
	return h ? h : 1;
}

/**
 * \brief Atomically save a project file, skipping compression and replacement when
 *        the serialized project state is identical to the previous save at \p file.
 */
RZ_API RzProjectErr rz_project_save_file_incremental(RZ_NONNULL RzCore *core, RZ_NONNULL const char *file, bool compress, RZ_NULLABLE RZ_OUT bool *skipped) {
	rz_return_val_if_fail(core && file, RZ_PROJECT_ERR_UNKNOWN);
	if (skipped) {
		*skipped = false;
	}

	char *tmp_raw = NULL;
	char *tmp_out = NULL;
	int fd_raw = rz_file_mkstemp("svprj", &tmp_raw);
	if (fd_raw == -1 || !tmp_raw) {
		return RZ_PROJECT_ERR_FILE;
	}
	close(fd_raw);

	RzProjectErr err = RZ_PROJECT_ERR_SUCCESS;
	const char *prev_prj_file = rz_config_get_string(core->config, "prj.file");
	char *saved_prev_prj_file = prev_prj_file ? rz_str_dup(prev_prj_file) : NULL;
	rz_config_set_string(core->config, "prj.file", file);

	RzProject *prj = sdb_new0();
	if (!prj) {
		err = RZ_PROJECT_ERR_UNKNOWN;
		goto cleanup;
	}
	err = rz_project_save(core, prj, file);
	if (err != RZ_PROJECT_ERR_SUCCESS) {
		sdb_free(prj);
		goto cleanup;
	}
	if (!sdb_text_save(prj, tmp_raw, true)) {
		err = RZ_PROJECT_ERR_FILE;
	}
	sdb_free(prj);

	if (err != RZ_PROJECT_ERR_SUCCESS) {
		goto cleanup;
	}

	ut64 digest = project_file_fnv1a(tmp_raw);
	if (digest && core->last_prj_save_hash == digest &&
		core->last_prj_save_path && RZ_STR_EQ(core->last_prj_save_path, file) &&
		rz_file_exists(file) && rz_file_is_deflated(file) == compress) {
		if (skipped) {
			*skipped = true;
		}
		goto cleanup;
	}

	const char *stage_path = tmp_raw;
	if (compress) {
		int fd_out = rz_file_mkstemp("svprjz", &tmp_out);
		if (fd_out == -1 || !tmp_out) {
			err = RZ_PROJECT_ERR_FILE;
			goto cleanup;
		}
		close(fd_out);
		if (!rz_file_deflate(tmp_raw, tmp_out)) {
			err = RZ_PROJECT_ERR_COMPRESSION_FAILED;
			goto cleanup;
		}
		stage_path = tmp_out;
	}

	if (!rz_file_move(stage_path, file)) {
		err = RZ_PROJECT_ERR_FILE;
		goto cleanup;
	}

	// Moved file no longer exists at stage_path
	if (stage_path == tmp_out) {
		RZ_FREE(tmp_out);
	} else {
		RZ_FREE(tmp_raw);
	}

	core->last_prj_save_hash = digest;
	free(core->last_prj_save_path);
	core->last_prj_save_path = rz_str_dup(file);
	if (core->snapshots) {
		char *snaps_dir = rz_str_newf("%s.snaps", file);
		if (snaps_dir) {
			rz_core_snapshots_save_dir(core, snaps_dir);
			free(snaps_dir);
		}
	}

cleanup:
	if (err != RZ_PROJECT_ERR_SUCCESS) {
		rz_config_set_string(core->config, "prj.file", saved_prev_prj_file ? saved_prev_prj_file : "");
	}
	free(saved_prev_prj_file);
	if (tmp_raw) {
		rz_file_rm(tmp_raw);
		free(tmp_raw);
	}
	if (tmp_out) {
		rz_file_rm(tmp_out);
		free(tmp_out);
	}
	return err;
}

RZ_API RzProjectErr rz_project_save_file(RzCore *core, const char *file, bool compress) {
	return rz_project_save_file_incremental(core, file, compress, NULL);
}

/// Load a file into an RzProject but don't actually migrate anything or load it into an RzCore
RZ_API RzProject *rz_project_load_file_raw(const char *file) {
	if (!rz_file_exists(file)) {
		return NULL;
	}
	RzProject *prj = sdb_new0();
	if (!prj) {
		return NULL;
	}

	char *tmp_file = NULL;
	const char *load_file = file;

	if (rz_file_is_deflated(file)) {
		int mkstemp_fd = rz_file_mkstemp("ldprj", &tmp_file);
		if (mkstemp_fd == -1 || !tmp_file) {
			sdb_free(prj);
			free(tmp_file);
			return NULL;
		}
		close(mkstemp_fd);
		if (!rz_file_inflate(file, tmp_file)) {
			sdb_free(prj);
			prj = NULL;
			goto return_goto;
		}
		load_file = tmp_file;
	}

	if (!sdb_text_load(prj, load_file)) {
		sdb_free(prj);
		prj = NULL;
	}

return_goto:
	if (tmp_file) {
		rz_file_rm(tmp_file);
		free(tmp_file);
	}
	return prj;
}

RZ_API void rz_project_free(RzProject *prj) {
	sdb_free(prj);
}

RZ_API RzProjectErr rz_project_load(RzCore *core, RzProject *prj, bool load_bin_io, RZ_NULLABLE const char *file, RzSerializeResultInfo *res) {
	rz_return_val_if_fail(core && prj, RZ_PROJECT_ERR_UNKNOWN);
	const char *type = sdb_const_get(prj, RZ_PROJECT_KEY_TYPE);
	if (!type || strcmp(type, RZ_PROJECT_TYPE) != 0) {
		return RZ_PROJECT_ERR_INVALID_TYPE;
	}
	const char *version_str = sdb_const_get(prj, RZ_PROJECT_KEY_VERSION);
	if (!version_str) {
		return RZ_PROJECT_ERR_INVALID_VERSION;
	}
	unsigned long version = strtoul(version_str, NULL, 0);
	if (!version || version == ULONG_MAX) {
		return RZ_PROJECT_ERR_INVALID_VERSION;
	}
	if (version > RZ_PROJECT_VERSION) {
		return RZ_PROJECT_ERR_NEWER_VERSION;
	}
	if (!rz_project_migrate(prj, version, res)) {
		return RZ_PROJECT_ERR_MIGRATION_FAILED;
	}

	Sdb *core_db = sdb_ns(prj, "core", false);
	if (!core_db) {
		RZ_SERIALIZE_ERR(res, "missing core namespace");
		return RZ_PROJECT_ERR_INVALID_CONTENTS;
	}
	if (!rz_serialize_core_load(core_db, core, load_bin_io, file, res)) {
		return RZ_PROJECT_ERR_INVALID_CONTENTS;
	}

	rz_config_set(core->config, "prj.file", file);
	rz_core_analysis_undo_clear(core);
	RZ_FREE_CUSTOM(core->snapshots, rz_core_snapshots_free);
	core->last_prj_save_hash = 0;
	RZ_FREE(core->last_prj_save_path);

	return RZ_PROJECT_ERR_SUCCESS;
}

RZ_API RzProjectErr rz_project_load_file(RzCore *core, const char *file, bool load_bin_io, RzSerializeResultInfo *res) {
	RzProject *prj = rz_project_load_file_raw(file);
	if (!prj) {
		RZ_SERIALIZE_ERR(res, "failed to read database file");
		return RZ_PROJECT_ERR_FILE;
	}
	RzProjectErr ret = rz_project_load(core, prj, load_bin_io, file, res);
	sdb_free(prj);
	if (ret == RZ_PROJECT_ERR_SUCCESS) {
		char *snaps_dir = rz_str_newf("%s.snaps", file);
		if (snaps_dir) {
			rz_core_snapshots_load_dir(core, snaps_dir);
			free(snaps_dir);
		}
	}
	return ret;
}

RZ_API bool rz_core_project_load_for_cli(RzCore *core, const char *file, bool load_bin_io) {
	RzSerializeResultInfo *res = rz_serialize_result_info_new();
	RzProjectErr err = rz_project_load_file(core, file, load_bin_io, res);
	if (err != RZ_PROJECT_ERR_SUCCESS) {
		RZ_LOG_ERROR("core: Failed to load project: %s\n", rz_project_err_message(err));
	} else if (!rz_list_empty(res)) {
		rz_cons_printf(core->cons, "Detailed project load info:\n");
	}
	RzListIter *it;
	char *s;
	rz_list_foreach (res, it, s) {
		rz_cons_printf(core->cons, "  %s\n", s);
	}
	rz_serialize_result_info_free(res);
	return err == RZ_PROJECT_ERR_SUCCESS;
}
