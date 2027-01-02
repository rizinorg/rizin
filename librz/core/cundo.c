// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util/rz_serialize.h>

#define RZ_CORE_ANALYSIS_UNDO_MAX_DEPTH 32u

typedef struct {
	char *label;
	Sdb *db;
	ut64 offset;
} AnalysisSnapshot;

struct rz_core_analysis_undo_t {
	RzPVector /*<AnalysisSnapshot *>*/ undo_stack;
	RzPVector /*<AnalysisSnapshot *>*/ redo_stack;
	size_t max_depth;
};

static void snapshot_free(void *ptr) {
	AnalysisSnapshot *snap = ptr;
	if (!snap) {
		return;
	}
	free(snap->label);
	sdb_free(snap->db);
	free(snap);
}

static RZ_OWN AnalysisSnapshot *snapshot_capture(RZ_NONNULL RzCore *core, RZ_NULLABLE const char *label) {
	AnalysisSnapshot *snap = RZ_NEW0(AnalysisSnapshot);
	if (!snap) {
		return NULL;
	}
	snap->db = sdb_new0();
	if (!snap->db) {
		free(snap);
		return NULL;
	}
	if (label) {
		snap->label = rz_str_dup(label);
	}
	snap->offset = core->offset;
	rz_serialize_flag_save(sdb_ns(snap->db, "flags", true), core->flags);
	rz_serialize_mark_save(sdb_ns(snap->db, "marks", true), core->marks);
	rz_serialize_analysis_save(sdb_ns(snap->db, "analysis", true), core->analysis);
	return snap;
}

static bool snapshot_restore(RZ_NONNULL RzCore *core, RZ_NONNULL AnalysisSnapshot *snap) {
	RzSerializeResultInfo *res = rz_serialize_result_info_new();
	bool ok = true;
	Sdb *sub = sdb_ns(snap->db, "flags", false);
	if (!sub || !rz_serialize_flag_load(sub, core->flags, res)) {
		ok = false;
	}
	if (ok) {
		sub = sdb_ns(snap->db, "marks", false);
		if (!sub || !rz_serialize_mark_load(sub, core->marks, res)) {
			ok = false;
		}
	}
	if (ok) {
		sub = sdb_ns(snap->db, "analysis", false);
		if (!sub || !rz_serialize_analysis_load(sub, core->analysis, res)) {
			ok = false;
		}
	}
	if (ok) {
		core->offset = snap->offset;
		rz_core_block_read(core);
	}
	rz_serialize_result_info_free(res);
	return ok;
}

static RzCoreAnalysisUndo *analysis_undo_ensure(RZ_NONNULL RzCore *core) {
	if (core->analysis_undo) {
		return core->analysis_undo;
	}
	RzCoreAnalysisUndo *u = RZ_NEW0(RzCoreAnalysisUndo);
	if (!u) {
		return NULL;
	}
	rz_pvector_init(&u->undo_stack, snapshot_free);
	rz_pvector_init(&u->redo_stack, snapshot_free);
	u->max_depth = RZ_CORE_ANALYSIS_UNDO_MAX_DEPTH;
	core->analysis_undo = u;
	return u;
}

/**
 * \brief Capture an in-memory checkpoint of analysis, flags, and marks for undo/rollback.
 *
 * Pushing a new checkpoint clears any pending redo stack.
 */
RZ_API bool rz_core_analysis_undo_checkpoint(RZ_NONNULL RzCore *core, RZ_NULLABLE const char *label) {
	rz_return_val_if_fail(core, false);
	RzCoreAnalysisUndo *u = analysis_undo_ensure(core);
	if (!u) {
		return false;
	}
	AnalysisSnapshot *snap = snapshot_capture(core, label);
	if (!snap) {
		return false;
	}
	rz_pvector_clear(&u->redo_stack);
	if (u->max_depth > 0 && rz_pvector_len(&u->undo_stack) >= u->max_depth) {
		AnalysisSnapshot *oldest = rz_pvector_remove_at(&u->undo_stack, 0);
		snapshot_free(oldest);
	}
	rz_pvector_push(&u->undo_stack, snap);
	return true;
}

/**
 * \brief Roll back analysis, flags, and marks to the most recent checkpoint.
 */
RZ_API bool rz_core_analysis_undo(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core, false);
	RzCoreAnalysisUndo *u = core->analysis_undo;
	if (!u || rz_pvector_empty(&u->undo_stack)) {
		return false;
	}
	AnalysisSnapshot *cur = snapshot_capture(core, NULL);
	if (!cur) {
		return false;
	}
	AnalysisSnapshot *target = rz_pvector_pop(&u->undo_stack);
	bool ok = snapshot_restore(core, target);
	if (ok) {
		rz_pvector_push(&u->redo_stack, cur);
		snapshot_free(target);
	} else {
		rz_pvector_push(&u->undo_stack, target);
		snapshot_free(cur);
	}
	return ok;
}

/**
 * \brief Re-apply the most recently undone analysis state.
 */
RZ_API bool rz_core_analysis_redo(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core, false);
	RzCoreAnalysisUndo *u = core->analysis_undo;
	if (!u || rz_pvector_empty(&u->redo_stack)) {
		return false;
	}
	AnalysisSnapshot *cur = snapshot_capture(core, NULL);
	if (!cur) {
		return false;
	}
	AnalysisSnapshot *target = rz_pvector_pop(&u->redo_stack);
	bool ok = snapshot_restore(core, target);
	if (ok) {
		rz_pvector_push(&u->undo_stack, cur);
		snapshot_free(target);
	} else {
		rz_pvector_push(&u->redo_stack, target);
		snapshot_free(cur);
	}
	return ok;
}

/**
 * \brief Return the number of available undo checkpoints.
 */
RZ_API size_t rz_core_analysis_undo_count(RZ_NONNULL const RzCore *core) {
	rz_return_val_if_fail(core, 0);
	return core->analysis_undo ? rz_pvector_len(&core->analysis_undo->undo_stack) : 0;
}

/**
 * \brief Return the number of available redo checkpoints.
 */
RZ_API size_t rz_core_analysis_redo_count(RZ_NONNULL const RzCore *core) {
	rz_return_val_if_fail(core, 0);
	return core->analysis_undo ? rz_pvector_len(&core->analysis_undo->redo_stack) : 0;
}

/**
 * \brief Clear all undo and redo checkpoints.
 */
RZ_API void rz_core_analysis_undo_clear(RZ_NONNULL RzCore *core) {
	rz_return_if_fail(core);
	if (!core->analysis_undo) {
		return;
	}
	rz_pvector_clear(&core->analysis_undo->undo_stack);
	rz_pvector_clear(&core->analysis_undo->redo_stack);
}

/**
 * \brief Free an analysis undo/redo history instance.
 */
RZ_API void rz_core_analysis_undo_free(RZ_NULLABLE RzCoreAnalysisUndo *undo) {
	if (!undo) {
		return;
	}
	rz_pvector_fini(&undo->undo_stack);
	rz_pvector_fini(&undo->redo_stack);
	free(undo);
}
