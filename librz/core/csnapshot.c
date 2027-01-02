// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util/rz_serialize.h>
#if HAVE_ZLIB
#include <zlib.h>
#endif

#define SNAPSHOT_MAX_INFLATE_SIZE (64 * 1024 * 1024)
#define SNAPSHOT_INFLATE_CHUNK    (64 * 1024)

typedef struct {
	ut32 id;
	ut32 parent_id;
	ut64 timestamp;
	ut64 offset;
	ut64 digest;
	char *desc;
	ut8 *blob;
	size_t blob_size;
	bool persisted;
} CoreSnapshot;

struct rz_core_snapshots_t {
	RzPVector /*<CoreSnapshot *>*/ items;
	char *persisted_dir;
	ut32 next_id;
	ut32 current_id;
};

static void core_snapshot_free(void *ptr) {
	CoreSnapshot *snap = ptr;
	if (!snap) {
		return;
	}
	free(snap->desc);
	free(snap->blob);
	free(snap);
}

static ut64 fnv1a_bytes(const ut8 *data, size_t sz) {
	ut64 h = 14695981039346656037ULL;
	for (size_t i = 0; i < sz; i++) {
		h ^= data[i];
		h *= 1099511628211ULL;
	}
	return h ? h : 1;
}

static void snapshot_io_cache_save(RZ_NONNULL Sdb *db, RZ_NONNULL RzIO *io) {
	sdb_num_set(db, "cached", (ut64)io->cached);
	size_t count = rz_pvector_len(&io->cache);
	sdb_num_set(db, "count", (ut64)count);
	for (size_t i = 0; i < count; i++) {
		RzIOCache *c = rz_pvector_at(&io->cache, i);
		if (!c || !c->data || rz_itv_size(c->itv) == 0) {
			continue;
		}
		char *hex = rz_hex_bin2strdup(c->data, (int)rz_itv_size(c->itv));
		if (!hex) {
			continue;
		}
		char key[32];
		char *val = rz_str_newf("0x%" PFMT64x ":%s", rz_itv_begin(c->itv), hex);
		free(hex);
		if (val) {
			sdb_set(db, rz_strf(key, "%" PFMTSZu, i), val);
			free(val);
		}
	}
}

static void snapshot_io_cache_load(RZ_NONNULL Sdb *db, RZ_NONNULL RzIO *io) {
	int cached = (int)sdb_num_get(db, "cached");
	size_t count = (size_t)sdb_num_get(db, "count");
	// Re-init after rz_io_close_all() which calls rz_io_cache_fini() and clears the pvector free callback
	rz_io_cache_fini(io);
	rz_io_cache_init(io);
	io->cached = cached;
	for (size_t i = 0; i < count; i++) {
		char key[32];
		const char *val = sdb_const_get(db, rz_strf(key, "%" PFMTSZu, i));
		if (!val) {
			continue;
		}
		const char *colon = strchr(val, ':');
		if (!colon || !colon[1]) {
			continue;
		}
		ut64 addr = strtoull(val, NULL, 16);
		size_t hex_len = strlen(colon + 1);
		ut8 *bytes = malloc((hex_len / 2) + 2);
		if (!bytes) {
			continue;
		}
		int n = rz_hex_str2bin(colon + 1, bytes);
		if (n > 0) {
			rz_io_cache_write(io, addr, bytes, (size_t)n);
		}
		free(bytes);
	}
}

static RZ_OWN char *snapshot_serialize_raw(RZ_NONNULL RzCore *core, RZ_OUT size_t *out_sz, RZ_OUT ut64 *out_digest) {
	char *tmp = NULL;
	int fd = rz_file_mkstemp("rzsnap", &tmp);
	if (fd == -1 || !tmp) {
		return NULL;
	}
	close(fd);

	Sdb *db = sdb_new0();
	if (!db) {
		rz_file_rm(tmp);
		free(tmp);
		return NULL;
	}
	rz_serialize_flag_save(sdb_ns(db, "flags", true), core->flags);
	rz_serialize_mark_save(sdb_ns(db, "marks", true), core->marks);
	rz_serialize_analysis_save(sdb_ns(db, "analysis", true), core->analysis);
	if (core->io) {
		snapshot_io_cache_save(sdb_ns(db, "io_cache", true), core->io);
	}
	bool saved = sdb_text_save(db, tmp, true);
	sdb_free(db);

	char *raw = NULL;
	size_t sz = 0;
	if (saved) {
		raw = rz_file_slurp(tmp, &sz);
	}
	rz_file_rm(tmp);
	free(tmp);
	if (!raw) {
		return NULL;
	}
	*out_sz = sz;
	*out_digest = fnv1a_bytes((const ut8 *)raw, sz);
	return raw;
}

static RZ_OWN ut8 *snapshot_inflate_bounded(RZ_NONNULL const ut8 *src, size_t src_len, size_t max_out, RZ_OUT size_t *out_len) {
	*out_len = 0;
#if HAVE_ZLIB
	if (!src || src_len == 0 || src_len > (size_t)UINT_MAX || max_out == 0) {
		return NULL;
	}
	z_stream stream;
	memset(&stream, 0, sizeof(stream));
	stream.next_in = (Bytef *)src;
	stream.avail_in = (uInt)src_len;
	if (inflateInit2(&stream, MAX_WBITS + 32) != Z_OK) {
		return NULL;
	}
	size_t cap = RZ_MIN(max_out, RZ_MAX(src_len * 2, (size_t)SNAPSHOT_INFLATE_CHUNK));
	ut8 *out = malloc(cap);
	if (!out) {
		inflateEnd(&stream);
		return NULL;
	}
	size_t total = 0;
	int ret = Z_OK;
	while (ret != Z_STREAM_END) {
		if (total >= cap) {
			if (cap >= max_out) {
				free(out);
				inflateEnd(&stream);
				return NULL;
			}
			size_t new_cap = cap <= max_out / 2 ? cap * 2 : max_out;
			ut8 *grown = realloc(out, new_cap);
			if (!grown) {
				free(out);
				inflateEnd(&stream);
				return NULL;
			}
			out = grown;
			cap = new_cap;
		}
		size_t avail = cap - total;
		stream.next_out = out + total;
		stream.avail_out = (uInt)RZ_MIN(avail, (size_t)SNAPSHOT_INFLATE_CHUNK);
		uInt before = stream.avail_out;
		ret = inflate(&stream, Z_NO_FLUSH);
		total += (size_t)(before - stream.avail_out);
		if (ret == Z_STREAM_END) {
			break;
		}
		if (ret != Z_OK) {
			free(out);
			inflateEnd(&stream);
			return NULL;
		}
		if (stream.avail_in == 0 && stream.avail_out == before) {
			free(out);
			inflateEnd(&stream);
			return NULL;
		}
	}
	inflateEnd(&stream);
	if (total == 0) {
		free(out);
		return NULL;
	}
	*out_len = total;
	return out;
#else
	(void)src;
	(void)src_len;
	(void)max_out;
	return NULL;
#endif
}

static bool snapshot_restore_blob(RZ_NONNULL RzCore *core, RZ_NONNULL const CoreSnapshot *snap) {
	if (!snap->blob || snap->blob_size == 0) {
		return false;
	}
	size_t raw_len = 0;
	ut8 *raw = snapshot_inflate_bounded(snap->blob, snap->blob_size, SNAPSHOT_MAX_INFLATE_SIZE, &raw_len);
	if (!raw || raw_len == 0) {
		free(raw);
		return false;
	}
	Sdb *db = sdb_new0();
	if (!db) {
		free(raw);
		return false;
	}
	bool ok = sdb_text_load_buf(db, (char *)raw, raw_len);
	free(raw);
	if (!ok) {
		sdb_free(db);
		return false;
	}

	RzSerializeResultInfo *res = rz_serialize_result_info_new();
	Sdb *sub = sdb_ns(db, "flags", false);
	if (!sub || !rz_serialize_flag_load(sub, core->flags, res)) {
		ok = false;
	}
	if (ok) {
		sub = sdb_ns(db, "marks", false);
		if (!sub || !rz_serialize_mark_load(sub, core->marks, res)) {
			ok = false;
		}
	}
	if (ok) {
		sub = sdb_ns(db, "analysis", false);
		if (!sub || !rz_serialize_analysis_load(sub, core->analysis, res)) {
			ok = false;
		}
	}
	if (ok && core->io) {
		sub = sdb_ns(db, "io_cache", false);
		if (sub) {
			snapshot_io_cache_load(sub, core->io);
		}
	}
	if (ok) {
		core->offset = snap->offset;
		rz_core_block_read(core);
	}
	rz_serialize_result_info_free(res);
	sdb_free(db);
	return ok;
}

static RzCoreSnapshots *snapshots_ensure(RZ_NONNULL RzCore *core) {
	if (core->snapshots) {
		return core->snapshots;
	}
	RzCoreSnapshots *s = RZ_NEW0(RzCoreSnapshots);
	if (!s) {
		return NULL;
	}
	rz_pvector_init(&s->items, core_snapshot_free);
	s->next_id = 1;
	s->current_id = 0;
	core->snapshots = s;
	return s;
}

static CoreSnapshot *snapshots_find_by_id(RZ_NONNULL RzCoreSnapshots *s, ut32 id) {
	void **it;
	rz_pvector_foreach (&s->items, it) {
		CoreSnapshot *snap = *it;
		if (snap->id == id) {
			return snap;
		}
	}
	return NULL;
}

static CoreSnapshot *snapshots_find(RZ_NONNULL RzCoreSnapshots *s, RZ_NONNULL const char *id_or_desc, RZ_NULLABLE size_t *out_idx) {
	char *end = NULL;
	unsigned long parsed = strtoul(id_or_desc, &end, 10);
	if (end && *id_or_desc && *end == '\0' && parsed > 0 && parsed <= UT32_MAX) {
		for (size_t i = 0; i < rz_pvector_len(&s->items); i++) {
			CoreSnapshot *snap = rz_pvector_at(&s->items, i);
			if (snap->id == (ut32)parsed) {
				if (out_idx) {
					*out_idx = i;
				}
				return snap;
			}
		}
	}
	// Search newest-first by exact description label
	for (size_t i = rz_pvector_len(&s->items); i > 0; i--) {
		CoreSnapshot *snap = rz_pvector_at(&s->items, i - 1);
		if (snap->desc && RZ_STR_EQ(snap->desc, id_or_desc)) {
			if (out_idx) {
				*out_idx = i - 1;
			}
			return snap;
		}
	}
	return NULL;
}

static RZ_OWN char *snapshots_sidecar_dir(RZ_NONNULL RzCore *core) {
	const char *prj = rz_config_get_string(core->config, "prj.file");
	if (RZ_STR_ISEMPTY(prj)) {
		return NULL;
	}
	return rz_str_newf("%s.snaps", prj);
}

static bool write_file_atomic(RZ_NONNULL const char *dst, RZ_NONNULL const ut8 *data, size_t sz) {
	char *tmp = NULL;
	int fd = rz_file_mkstemp("rzsnf", &tmp);
	if (fd == -1 || !tmp) {
		return false;
	}
	close(fd);
	bool ok = rz_file_dump(tmp, data, (int)sz, false) && rz_file_move(tmp, dst);
	if (!ok) {
		rz_file_rm(tmp);
	}
	free(tmp);
	return ok;
}

static bool snapshots_save_index(RZ_NONNULL RzCoreSnapshots *s, RZ_NONNULL const char *dir) {
	Sdb *idx = sdb_new0();
	if (!idx) {
		return false;
	}
	sdb_num_set(idx, "next_id", s->next_id);
	sdb_num_set(idx, "current_id", s->current_id);
	RzStrBuf ids;
	rz_strbuf_init(&ids);
	void **it;
	rz_pvector_foreach (&s->items, it) {
		CoreSnapshot *snap = *it;
		if (rz_strbuf_length(&ids) > 0) {
			rz_strbuf_append(&ids, ",");
		}
		rz_strbuf_appendf(&ids, "%u", snap->id);
		char key[64];
		sdb_num_set(idx, rz_strf(key, "snap.%u.parent", snap->id), snap->parent_id);
		sdb_num_set(idx, rz_strf(key, "snap.%u.time", snap->id), snap->timestamp);
		sdb_num_set(idx, rz_strf(key, "snap.%u.offset", snap->id), snap->offset);
		sdb_num_set(idx, rz_strf(key, "snap.%u.digest", snap->id), snap->digest);
		if (snap->desc) {
			sdb_set(idx, rz_strf(key, "snap.%u.desc", snap->id), snap->desc);
		}
	}
	sdb_set(idx, "ids", rz_strbuf_get(&ids));
	rz_strbuf_fini(&ids);

	char *idx_path = rz_file_path_join(dir, "index.sdb");
	char *tmp = NULL;
	int fd = rz_file_mkstemp("rzsni", &tmp);
	bool ok = false;
	if (idx_path && fd != -1 && tmp) {
		close(fd);
		ok = sdb_text_save(idx, tmp, true) && rz_file_move(tmp, idx_path);
		if (!ok) {
			rz_file_rm(tmp);
		}
	} else if (fd != -1) {
		close(fd);
	}
	free(tmp);
	free(idx_path);
	sdb_free(idx);
	return ok;
}

/**
 * \brief Persist all current session snapshots to \p dir (index.sdb + <id>.rzdb blobs).
 */
RZ_API bool rz_core_snapshots_save_dir(RZ_NONNULL RzCore *core, RZ_NONNULL const char *dir) {
	rz_return_val_if_fail(core && dir, false);
	RzCoreSnapshots *s = core->snapshots;
	if (!s) {
		return true;
	}
	if (!rz_sys_mkdirp(dir)) {
		return false;
	}
	bool same_dir = s->persisted_dir && RZ_STR_EQ(s->persisted_dir, dir);
	void **it;
	rz_pvector_foreach (&s->items, it) {
		CoreSnapshot *snap = *it;
		char name[32];
		char *blob_path = rz_file_path_join(dir, rz_strf(name, "%u.rzdb", snap->id));
		if (!blob_path) {
			return false;
		}
		bool ok = true;
		if (!(snap->persisted && same_dir && rz_file_exists(blob_path))) {
			ok = write_file_atomic(blob_path, snap->blob, snap->blob_size);
			if (ok) {
				snap->persisted = true;
			}
		}
		free(blob_path);
		if (!ok) {
			return false;
		}
	}
	if (!snapshots_save_index(s, dir)) {
		return false;
	}
	if (!same_dir) {
		free(s->persisted_dir);
		s->persisted_dir = rz_str_dup(dir);
	}
	return true;
}

/**
 * \brief Load persisted snapshots from \p dir into \p core.
 */
RZ_API bool rz_core_snapshots_load_dir(RZ_NONNULL RzCore *core, RZ_NONNULL const char *dir) {
	rz_return_val_if_fail(core && dir, false);
	char *idx_path = rz_file_path_join(dir, "index.sdb");
	if (!idx_path || !rz_file_exists(idx_path)) {
		free(idx_path);
		return false;
	}
	Sdb *idx = sdb_new0();
	if (!idx || !sdb_text_load(idx, idx_path)) {
		sdb_free(idx);
		free(idx_path);
		return false;
	}
	free(idx_path);

	RzCoreSnapshots *s = snapshots_ensure(core);
	if (!s) {
		sdb_free(idx);
		return false;
	}
	rz_pvector_clear(&s->items);
	free(s->persisted_dir);
	s->persisted_dir = rz_str_dup(dir);
	s->next_id = (ut32)sdb_num_get(idx, "next_id");
	s->current_id = (ut32)sdb_num_get(idx, "current_id");

	const char *ids_str = sdb_const_get(idx, "ids");
	if (RZ_STR_ISNOTEMPTY(ids_str)) {
		RzList *id_list = rz_str_split_duplist(ids_str, ",", true);
		RzListIter *it;
		char *id_tok;
		rz_list_foreach (id_list, it, id_tok) {
			ut32 id = (ut32)strtoul(id_tok, NULL, 10);
			if (id == 0) {
				continue;
			}
			if (id >= s->next_id && id < UT32_MAX) {
				s->next_id = id + 1;
			}
			char name[32];
			char *blob_path = rz_file_path_join(dir, rz_strf(name, "%u.rzdb", id));
			size_t bsz = 0;
			char *bdata = blob_path ? rz_file_slurp(blob_path, &bsz) : NULL;
			free(blob_path);
			if (!bdata || bsz == 0) {
				free(bdata);
				continue;
			}
			CoreSnapshot *snap = RZ_NEW0(CoreSnapshot);
			if (!snap) {
				free(bdata);
				continue;
			}
			char key[64];
			snap->id = id;
			snap->parent_id = (ut32)sdb_num_get(idx, rz_strf(key, "snap.%u.parent", id));
			snap->timestamp = sdb_num_get(idx, rz_strf(key, "snap.%u.time", id));
			snap->offset = sdb_num_get(idx, rz_strf(key, "snap.%u.offset", id));
			snap->digest = sdb_num_get(idx, rz_strf(key, "snap.%u.digest", id));
			const char *desc = sdb_const_get(idx, rz_strf(key, "snap.%u.desc", id));
			snap->desc = desc ? rz_str_dup(desc) : NULL;
			snap->blob = (ut8 *)bdata;
			snap->blob_size = bsz;
			snap->persisted = true;
			rz_pvector_push(&s->items, snap);
		}
		rz_list_free(id_list);
	}
	RzList *entries = rz_sys_dir(dir);
	if (entries) {
		RzListIter *dit;
		char *entry;
		rz_list_foreach (entries, dit, entry) {
			if (!rz_str_endswith(entry, ".rzdb")) {
				continue;
			}
			char *end = NULL;
			unsigned long parsed = strtoul(entry, &end, 10);
			if (end && end != entry && RZ_STR_EQ(end, ".rzdb") && parsed > 0 && parsed < UT32_MAX) {
				ut32 disk_id = (ut32)parsed;
				if (disk_id >= s->next_id) {
					s->next_id = disk_id + 1;
				}
			}
		}
		rz_list_free(entries);
	}
	if (s->next_id == 0) {
		s->next_id = 1;
	}
	void **it;
	rz_pvector_foreach (&s->items, it) {
		CoreSnapshot *snap = *it;
		if (snap->parent_id != 0 && !snapshots_find_by_id(s, snap->parent_id)) {
			snap->parent_id = 0;
		}
	}
	if (s->current_id != 0 && !snapshots_find_by_id(s, s->current_id)) {
		s->current_id = 0;
	}
	sdb_free(idx);
	return true;
}

static ut32 snapshot_store_from_raw(RZ_NONNULL RzCore *core, RZ_NONNULL RzCoreSnapshots *s, RZ_NULLABLE const char *desc,
	RZ_NONNULL const char *raw, size_t raw_sz, ut64 digest) {
	int zlen = 0;
	ut8 *blob = rz_deflate((const ut8 *)raw, (int)raw_sz, NULL, &zlen);
	if (!blob || zlen <= 0) {
		free(blob);
		return 0;
	}
	CoreSnapshot *snap = RZ_NEW0(CoreSnapshot);
	if (!snap) {
		free(blob);
		return 0;
	}
	snap->id = s->next_id++;
	snap->parent_id = s->current_id;
	snap->timestamp = rz_time_now() / RZ_USEC_PER_SEC;
	snap->offset = core->offset;
	snap->digest = digest;
	snap->desc = RZ_STR_ISNOTEMPTY(desc) ? rz_str_dup(desc) : rz_str_newf("snapshot-%u", snap->id);
	snap->blob = blob;
	snap->blob_size = (size_t)zlen;
	snap->persisted = false;

	rz_pvector_push(&s->items, snap);
	s->current_id = snap->id;

	char *dir = snapshots_sidecar_dir(core);
	if (dir) {
		rz_core_snapshots_save_dir(core, dir);
		free(dir);
	}
	return snap->id;
}

/**
 * \brief Create a named, compressed database snapshot (child of current snapshot).
 *
 * Captures flags, marks, full analysis state (functions, xrefs, meta, types, classes),
 * IO cache patches, and current seek offset. Persists automatically to `<prj.file>.snaps/`
 * when a project file is active.
 */
RZ_API ut32 rz_core_snapshot_create(RZ_NONNULL RzCore *core, RZ_NULLABLE const char *desc) {
	rz_return_val_if_fail(core, 0);
	RzCoreSnapshots *s = snapshots_ensure(core);
	if (!s) {
		return 0;
	}
	size_t raw_sz = 0;
	ut64 digest = 0;
	char *raw = snapshot_serialize_raw(core, &raw_sz, &digest);
	if (!raw) {
		return 0;
	}
	ut32 id = snapshot_store_from_raw(core, s, desc, raw, raw_sz, digest);
	free(raw);
	return id;
}

/**
 * \brief Restore a snapshot by numeric ID or description without deleting sibling snapshots.
 *
 * When \p auto_save_dirty is true and the live core state differs from the active snapshot,
 * automatically captures a safety snapshot before restoring.
 */
RZ_API bool rz_core_snapshot_restore(RZ_NONNULL RzCore *core, RZ_NONNULL const char *id_or_desc, bool auto_save_dirty) {
	rz_return_val_if_fail(core && id_or_desc, false);
	RzCoreSnapshots *s = core->snapshots;
	if (!s) {
		return false;
	}
	CoreSnapshot *target = snapshots_find(s, id_or_desc, NULL);
	if (!target) {
		return false;
	}
	ut32 target_id = target->id;

	if (auto_save_dirty) {
		size_t cur_sz = 0;
		ut64 cur_digest = 0;
		char *cur_raw = snapshot_serialize_raw(core, &cur_sz, &cur_digest);
		if (cur_raw) {
			CoreSnapshot *cur_snap = s->current_id ? snapshots_find_by_id(s, s->current_id) : NULL;
			if (cur_digest && (!cur_snap || cur_snap->digest != cur_digest)) {
				char auto_desc[64];
				snapshot_store_from_raw(core, s, rz_strf(auto_desc, "auto: before restore #%u", target_id),
					cur_raw, cur_sz, cur_digest);
				target = snapshots_find_by_id(s, target_id);
				if (!target) {
					free(cur_raw);
					return false;
				}
			}
			free(cur_raw);
		}
	}

	if (!snapshot_restore_blob(core, target)) {
		return false;
	}
	s->current_id = target->id;
	char *dir = snapshots_sidecar_dir(core);
	if (dir) {
		snapshots_save_index(s, dir);
		free(dir);
	}
	return true;
}

/**
 * \brief Delete a snapshot by numeric ID or description, re-parenting its children.
 */
RZ_API bool rz_core_snapshot_delete(RZ_NONNULL RzCore *core, RZ_NONNULL const char *id_or_desc) {
	rz_return_val_if_fail(core && id_or_desc, false);
	RzCoreSnapshots *s = core->snapshots;
	if (!s) {
		return false;
	}
	size_t idx = 0;
	CoreSnapshot *target = snapshots_find(s, id_or_desc, &idx);
	if (!target) {
		return false;
	}
	ut32 del_id = target->id;
	ut32 new_parent = target->parent_id;

	void **it;
	rz_pvector_foreach (&s->items, it) {
		CoreSnapshot *snap = *it;
		if (snap->parent_id == del_id) {
			snap->parent_id = new_parent;
		}
	}
	if (s->current_id == del_id) {
		s->current_id = new_parent;
	}
	rz_pvector_remove_at(&s->items, idx);
	core_snapshot_free(target);

	char *dir = snapshots_sidecar_dir(core);
	if (dir) {
		char name[32];
		char *blob_path = rz_file_path_join(dir, rz_strf(name, "%u.rzdb", del_id));
		if (blob_path) {
			rz_file_rm(blob_path);
			free(blob_path);
		}
		snapshots_save_index(s, dir);
		free(dir);
	}
	return true;
}

RZ_API void rz_core_snapshot_info_free(RZ_NULLABLE RzCoreSnapshotInfo *info) {
	if (!info) {
		return;
	}
	free(info->desc);
	free(info);
}

/**
 * \brief Return a list of metadata entries for all snapshots in creation order.
 */
RZ_API RZ_OWN RzPVector /*<RzCoreSnapshotInfo *>*/ *rz_core_snapshot_list(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core, NULL);
	RzPVector *out = rz_pvector_new((RzPVectorFree)rz_core_snapshot_info_free);
	if (!out) {
		return NULL;
	}
	RzCoreSnapshots *s = core->snapshots;
	if (!s) {
		return out;
	}
	void **it;
	rz_pvector_foreach (&s->items, it) {
		CoreSnapshot *snap = *it;
		RzCoreSnapshotInfo *info = RZ_NEW0(RzCoreSnapshotInfo);
		if (!info) {
			continue;
		}
		info->id = snap->id;
		info->parent_id = snap->parent_id;
		info->timestamp = snap->timestamp;
		info->offset = snap->offset;
		info->digest = snap->digest;
		info->compressed_size = snap->blob_size;
		info->desc = snap->desc ? rz_str_dup(snap->desc) : NULL;
		info->is_current = (snap->id == s->current_id);
		rz_pvector_push(out, info);
	}
	return out;
}

RZ_API ut32 rz_core_snapshot_current_id(RZ_NONNULL const RzCore *core) {
	rz_return_val_if_fail(core, 0);
	return core->snapshots ? core->snapshots->current_id : 0;
}

RZ_API void rz_core_snapshots_free(RZ_NULLABLE RzCoreSnapshots *snaps) {
	if (!snaps) {
		return;
	}
	free(snaps->persisted_dir);
	rz_pvector_fini(&snaps->items);
	free(snaps);
}
