// SPDX-FileCopyrightText: 2020 thestr4ng3r
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util/rz_serialize.h>
#include <rz_io.h>

#include <errno.h>

/*
 *
 * SDB Format:
 *
 * /
 *   /files
 *     <fd>={perm:<int>, uri:<str>, name:<str>, referer?:<str>}
 *     /pcache
 *       <fd>.<ut64>={cached:<ut64>, data:<base64>}
 *   /io_cache (saved separately via rz_serialize_io_cache_save)
 *     <index>={"addr":<ut64>,"size":<ut64>,"data":"<base64>"}
 */

#define IO_CACHE_MAX_ENTRY_SIZE (64 * 1024 * 1024)
#define IO_CACHE_MAX_TOTAL_SIZE (256 * 1024 * 1024)
#define IO_CACHE_MAX_ENTRIES    (1024 * 1024)

typedef struct {
	int fd;
	int perm;
	char *uri;
	char *name;
	char *referer;
	HtUP *cache;
	void *data;
	struct rz_io_plugin_t *plugin;
	RzIO *io;
} RzIODescasd;

typedef struct {
	int fd;
	Sdb *db;
} PCacheSaveCtx;

static bool pcache_save_cb(void *user, const ut64 k, const void *v) {
	PCacheSaveCtx *ctx = user;
	const RzIODescCache *cache = v;
	char key[0x30];
	if (snprintf(key, sizeof(key), "%d.0x%" PFMT64x, ctx->fd, k) < 0) {
		return false;
	}
	char val[RZ_IO_DESC_CACHE_SIZE * 4 + 1];
	rz_base64_encode(val, cache->cdata, RZ_IO_DESC_CACHE_SIZE);
	return true;
}

static bool file_save_cb(void *user, void *data, ut32 id) {
	Sdb *db = user;
	RzIODesc *desc = (RzIODesc *)data;

	char key[0x20];
	if (snprintf(key, sizeof(key), "%d", desc->fd) < 0) {
		return false;
	}

	PJ *j = pj_new();
	if (!j) {
		return false;
	}
	pj_o(j);

	pj_ki(j, "perm", desc->perm);
	// obsz is irrelevant (never written, always 0)
	pj_ks(j, "uri", desc->uri);
	pj_ks(j, "name", desc->name);
	if (desc->referer) {
		pj_ks(j, "referer", desc->referer);
	}
	// TODO: plugin

	pj_end(j);
	sdb_set(db, key, pj_string(j));
	pj_free(j);

	if (ht_up_size(desc->cache)) {
		PCacheSaveCtx ctx = {
			.fd = desc->fd,
			.db = sdb_ns(db, "pcache", true)
		};
		ht_up_foreach(desc->cache, pcache_save_cb, &ctx);
	}
	return true;
}

RZ_API void rz_serialize_io_files_save(RZ_NONNULL Sdb *db, RZ_NONNULL RzIO *io) {
	sdb_ns(db, "pcache", true);
	rz_id_storage_foreach(io->files, file_save_cb, db);
}

RZ_API bool rz_serialize_io_files_load(RZ_NONNULL Sdb *db, RZ_NONNULL RzIO *io, RZ_NULLABLE RzSerializeResultInfo *res) {
	// TODO
	return true;
}

RZ_API void rz_serialize_io_save(RZ_NONNULL Sdb *db, RZ_NONNULL RzIO *io) {
	rz_serialize_io_files_save(sdb_ns(db, "files", true), io);
}

RZ_API bool rz_serialize_io_load(RZ_NONNULL Sdb *db, RZ_NONNULL RzIO *io, RZ_NULLABLE RzSerializeResultInfo *res) {
	// TODO: purge RzIO?
	bool ret = false;
	Sdb *subdb;
#define SUB(ns, call) RZ_SERIALIZE_SUB_DO(db, subdb, res, ns, call, goto beach;)
	SUB("files", rz_serialize_io_files_load(subdb, io, res));
#undef SUB
	ret = true;
beach:
	return ret;
}

/**
 * \brief Serialize RzIO write cache entries into an SDB namespace.
 *
 * Entries are keyed sequentially ("0", "1", ...) so overlapping cache writes
 * are replayed in their original insertion order on load.
 *
 * \param db SDB namespace to write serialized cache entries into
 * \param io RzIO instance whose write cache is serialized
 */
RZ_API void rz_serialize_io_cache_save(RZ_NONNULL Sdb *db, RZ_NONNULL RzIO *io) {
	rz_return_if_fail(db && io);

	size_t idx = 0;
	void **it;
	rz_pvector_foreach (&io->cache, it) {
		const RzIOCache *c = *it;
		ut64 size = rz_itv_size(c->itv);
		if (!size || c->written) {
			continue;
		}
		char *b64 = rz_base64_encode_dyn(c->data, (size_t)size);
		PJ *j = b64 ? pj_new() : NULL;
		if (!j) {
			free(b64);
			return;
		}
		pj_o(j);
		pj_kn(j, "addr", rz_itv_begin(c->itv));
		pj_kn(j, "size", size);
		pj_ks(j, "data", b64);
		pj_end(j);

		char key[32];
		snprintf(key, sizeof(key), "%" PFMTSZu, idx++);
		sdb_set(db, key, pj_string(j));
		pj_free(j);
		free(b64);
	}
}

enum {
	CACHE_FIELD_ADDR,
	CACHE_FIELD_SIZE,
	CACHE_FIELD_DATA,
};

static RzKeyParser *cache_parser_new(void) {
	RzKeyParser *parser = rz_key_parser_new();
	if (!parser) {
		return NULL;
	}
	rz_key_parser_add(parser, "addr", CACHE_FIELD_ADDR);
	rz_key_parser_add(parser, "size", CACHE_FIELD_SIZE);
	rz_key_parser_add(parser, "data", CACHE_FIELD_DATA);
	return parser;
}

static bool parse_cache_index(const char *s, ut64 *out) {
	const char *p = s;
	for (; *p; p++) {
		if (*p < '0' || *p > '9') {
			return false;
		}
	}
	errno = 0;
	unsigned long long val = strtoull(s, NULL, 10);
	if (p == s || errno == ERANGE) {
		return false;
	}
	*out = (ut64)val;
	return true;
}

static int cmp_cache_index_asc(const void *a, const void *b, RZ_UNUSED void *user) {
	const SdbKv *ka = a;
	const SdbKv *kb = b;
	ut64 ia = strtoull(sdbkv_key(ka), NULL, 10);
	ut64 ib = strtoull(sdbkv_key(kb), NULL, 10);
	return RZ_NUM_CMP(ia, ib);
}

static bool is_valid_base64_str(const char *s, size_t len) {
	if (!len || (len % 4) != 0) {
		return false;
	}
	size_t pad = 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '=') {
			pad++;
			if (pad > 2) {
				return false;
			}
			continue;
		}
		if (pad > 0) {
			return false;
		}
		if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/')) {
			return false;
		}
	}
	return true;
}

static bool cache_load_item(RzIO *io, RzKeyParser *parser, const char *k, const char *v,
	size_t *total_bytes, RZ_NULLABLE RzSerializeResultInfo *res) {
	bool ret = false;
	ut8 *buf = NULL;
	char *json_str = rz_str_dup(v);
	if (!json_str) {
		return false;
	}
	RzJson *json = rz_json_parse(json_str);
	if (!json || json->type != RZ_JSON_OBJECT) {
		RZ_SERIALIZE_ERR(res, "failed to parse io cache entry \"%s\" as json object", k);
		goto out;
	}

	ut64 addr = 0;
	ut64 size = 0;
	const char *data_str = NULL;
	bool has_addr = false;
	bool has_size = false;
	bool has_data = false;
	bool bad_type = false;

	RZ_KEY_PARSER_JSON(parser, json, child, {
		case CACHE_FIELD_ADDR:
			if (child->type != RZ_JSON_INTEGER || child->num.dbl_value < 0) {
				bad_type = true;
				break;
			}
			addr = child->num.u_value;
			has_addr = true;
			break;
		case CACHE_FIELD_SIZE:
			if (child->type != RZ_JSON_INTEGER || child->num.dbl_value < 0) {
				bad_type = true;
				break;
			}
			size = child->num.u_value;
			has_size = true;
			break;
		case CACHE_FIELD_DATA:
			if (child->type != RZ_JSON_STRING || !child->str_value) {
				bad_type = true;
				break;
			}
			data_str = child->str_value;
			has_data = true;
			break;
		default:
			break;
	})

	if (bad_type || !has_addr || !has_size || !has_data) {
		RZ_SERIALIZE_ERR(res, "invalid or missing fields in io cache entry \"%s\"", k);
		goto out;
	}
	if (!size || size > IO_CACHE_MAX_ENTRY_SIZE || UT64_ADD_OVFCHK(addr, size)) {
		RZ_SERIALIZE_ERR(res, "invalid address or size in io cache entry \"%s\"", k);
		goto out;
	}
	if (SZT_ADD_OVFCHK(*total_bytes, (size_t)size) || *total_bytes + (size_t)size > IO_CACHE_MAX_TOTAL_SIZE) {
		RZ_SERIALIZE_ERR(res, "io cache total size exceeds limit at entry \"%s\"", k);
		goto out;
	}

	size_t b64_len = strlen(data_str);
	size_t max_b64 = 4 * (((size_t)size + 2) / 3);
	if (!b64_len || b64_len > max_b64 || !is_valid_base64_str(data_str, b64_len)) {
		RZ_SERIALIZE_ERR(res, "invalid base64 data in io cache entry \"%s\"", k);
		goto out;
	}

	size_t buf_cap = 1 + 3 * (b64_len / 4) + (3 * (b64_len % 4 + 1)) / 4;
	buf = malloc(buf_cap);
	if (!buf) {
		goto out;
	}
	st64 dec_len = rz_base64_decode(buf, data_str, (st64)b64_len);
	if (dec_len < 0 || (ut64)dec_len != size) {
		RZ_SERIALIZE_ERR(res, "decoded data size mismatch in io cache entry \"%s\"", k);
		goto out;
	}

	if (!rz_io_cache_write(io, addr, buf, (size_t)size)) {
		RZ_SERIALIZE_ERR(res, "failed to apply io cache entry \"%s\"", k);
		goto out;
	}
	*total_bytes += (size_t)size;
	ret = true;

out:
	free(buf);
	rz_json_free(json);
	free(json_str);
	return ret;
}

/**
 * \brief Deserialize RzIO write cache entries from an SDB namespace.
 *
 * Clears any existing write cache entries (preserving \c io->cached) and replays
 * the serialized entries in ascending numeric key order.
 *
 * \param db SDB namespace containing serialized cache entries
 * \param io RzIO instance to load cache entries into
 * \param res Optional result info list for error diagnostics
 * \return true on success, false if any entry is invalid or cannot be applied
 */
RZ_API bool rz_serialize_io_cache_load(RZ_NONNULL Sdb *db, RZ_NONNULL RzIO *io, RZ_NULLABLE RzSerializeResultInfo *res) {
	rz_return_val_if_fail(db && io, false);

	bool ret = false;
	RzKeyParser *parser = NULL;
	RzPVector /*<SdbKv *>*/ *db_items = sdb_get_items(db, false);
	if (!db_items) {
		return false;
	}
	if (rz_pvector_len(db_items) > IO_CACHE_MAX_ENTRIES) {
		RZ_SERIALIZE_ERR(res, "too many io cache entries");
		goto out;
	}

	void **it;
	rz_pvector_foreach (db_items, it) {
		const SdbKv *kv = *it;
		ut64 idx = 0;
		if (!parse_cache_index(sdbkv_key(kv), &idx)) {
			RZ_SERIALIZE_ERR(res, "invalid io cache index key \"%s\"", sdbkv_key(kv));
			goto out;
		}
	}
	rz_pvector_sort(db_items, cmp_cache_index_asc, NULL);

	ut64 prev_idx = 0;
	for (size_t i = 0; i < rz_pvector_len(db_items); i++) {
		const SdbKv *kv = rz_pvector_at(db_items, i);
		ut64 cur_idx = strtoull(sdbkv_key(kv), NULL, 10);
		if (i > 0 && cur_idx == prev_idx) {
			RZ_SERIALIZE_ERR(res, "duplicate io cache index key \"%s\"", sdbkv_key(kv));
			goto out;
		}
		prev_idx = cur_idx;
	}

	if (rz_pvector_empty(db_items)) {
		rz_io_cache_reset(io, io->cached);
		ret = true;
		goto out;
	}

	parser = cache_parser_new();
	if (!parser) {
		goto out;
	}

	rz_io_cache_reset(io, io->cached);

	ret = true;
	size_t total_bytes = 0;
	rz_pvector_foreach (db_items, it) {
		const SdbKv *kv = *it;
		if (!cache_load_item(io, parser, sdbkv_key(kv), sdbkv_value(kv), &total_bytes, res)) {
			ret = false;
			break;
		}
	}
	if (!ret) {
		rz_io_cache_reset(io, io->cached);
	}

out:
	rz_key_parser_free(parser);
	rz_pvector_free(db_items);
	return ret;
}
