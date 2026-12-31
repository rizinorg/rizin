// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util/rz_base64.h>
#include <rz_util/rz_json.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

#define RPC_ERR_PARSE_ERROR      (-32700)
#define RPC_ERR_INVALID_REQUEST  (-32600)
#define RPC_ERR_METHOD_NOT_FOUND (-32601)
#define RPC_ERR_INVALID_PARAMS   (-32602)
#define RPC_ERR_INTERNAL_ERROR   (-32603)
#define RPC_MAX_FRAME_BYTES      (16u * 1024u * 1024u)
#define RPC_MAX_IO_BYTES         (1024u * 1024u)
#define RPC_MAX_BATCH_CMDS       256u
#define RPC_MAX_HEADERS          32u
#define RPC_LINE_INIT_CAP        1024u
#define RPC_MAX_FIELDS           64u
#define RPC_DEFAULT_CHUNK_BYTES  (64u * 1024u)
#define RPC_MIN_CHUNK_BYTES      1024u
#define RPC_MAX_CHUNK_BYTES      (4u * 1024u * 1024u)

typedef struct {
	const char *cmd;
	ut64 max_bytes;
	bool has_page_opts;
	bool has_page_limit;
	ut64 page_offset;
	ut64 page_limit;
	const char *fields[RPC_MAX_FIELDS];
	size_t n_fields;
	bool stream;
	size_t chunk_bytes;
} RpcCmdParams;

typedef struct {
	FILE *out;
	bool framed;
	const RzJson *req_id;
	bool io_err;
} RpcStreamCtx;

static bool rpc_is_valid_id(RZ_NULLABLE const RzJson *id_node) {
	if (!id_node) {
		return true;
	}
	return id_node->type == RZ_JSON_NULL ||
		id_node->type == RZ_JSON_STRING ||
		id_node->type == RZ_JSON_INTEGER ||
		id_node->type == RZ_JSON_DOUBLE;
}

static void rpc_write_id(RZ_NONNULL PJ *pj, RZ_NULLABLE const RzJson *id_node) {
	pj_k(pj, "id");
	if (!id_node || id_node->type == RZ_JSON_NULL) {
		pj_null(pj);
	} else {
		rz_json_to_pj(id_node, pj, false);
	}
}

static RZ_OWN char *rpc_make_error(RZ_NULLABLE const RzJson *id_node, int code, RZ_NONNULL const char *message) {
	PJ *pj = pj_new();
	if (!pj) {
		return NULL;
	}
	pj_o(pj);
	pj_ks(pj, "jsonrpc", "2.0");
	rpc_write_id(pj, id_node);
	pj_ko(pj, "error");
	pj_ki(pj, "code", code);
	pj_ks(pj, "message", message);
	pj_end(pj);
	pj_end(pj);
	return pj_drain(pj);
}

static size_t rpc_utf8_prefix_len(RZ_NONNULL const char *s, size_t len, size_t max_bytes) {
	if (len <= max_bytes) {
		return len;
	}
	size_t n = max_bytes;
	while (n > 0 && (((ut8)s[n] & 0xc0) == 0x80)) {
		n--;
	}
	return n;
}

static bool rpc_is_json_ws(char c) {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool rpc_parse_ut64_node(RZ_NULLABLE const RzJson *node, RZ_NONNULL RZ_OUT ut64 *val_out) {
	if (!node) {
		return false;
	}
	if (node->type == RZ_JSON_INTEGER) {
		if (node->num.dbl_value < 0) {
			return false;
		}
		*val_out = node->num.u_value;
		return true;
	}
	if (node->type == RZ_JSON_STRING && !RZ_STR_ISEMPTY(node->str_value)) {
		const char *p = node->str_value;
		while (*p == ' ' || *p == '\t') {
			p++;
		}
		if (!isdigit((unsigned char)*p)) {
			return false;
		}
		errno = 0;
		char *end = NULL;
		unsigned long long parsed = strtoull(p, &end, 0);
		if (errno != 0 || end == p) {
			return false;
		}
		while (*end == ' ' || *end == '\t') {
			end++;
		}
		if (*end != '\0') {
			return false;
		}
		*val_out = (ut64)parsed;
		return true;
	}
	return false;
}

static bool rpc_write_frame(RZ_NONNULL FILE *out, bool framed, RZ_NONNULL const char *payload) {
	int wret;
	if (framed) {
		size_t rlen = strlen(payload);
		wret = fprintf(out, "Content-Length: %zu\r\n\r\n%s", rlen, payload);
	} else {
		wret = fprintf(out, "%s\n", payload);
	}
	return wret >= 0 && fflush(out) == 0 && !ferror(out);
}

static bool rpc_emit_text_chunk(RZ_NONNULL RpcStreamCtx *sctx, ut64 seq, RZ_NONNULL const char *data, size_t len) {
	PJ *pj = pj_new();
	if (!pj) {
		sctx->io_err = true;
		return false;
	}
	char *copy = malloc(len + 1);
	if (!copy) {
		pj_free(pj);
		sctx->io_err = true;
		return false;
	}
	memcpy(copy, data, len);
	copy[len] = '\0';

	pj_o(pj);
	pj_ks(pj, "jsonrpc", "2.0");
	pj_ks(pj, "method", "rizin.chunk");
	pj_ko(pj, "params");
	pj_k(pj, "request_id");
	if (!sctx->req_id || sctx->req_id->type == RZ_JSON_NULL) {
		pj_null(pj);
	} else {
		rz_json_to_pj(sctx->req_id, pj, false);
	}
	pj_kn(pj, "seq", seq);
	pj_kn(pj, "bytes", (ut64)len);
	pj_ks(pj, "data", copy);
	pj_end(pj);
	pj_end(pj);
	free(copy);

	char *msg = pj_drain(pj);
	if (!msg) {
		sctx->io_err = true;
		return false;
	}
	bool ok = rpc_write_frame(sctx->out, sctx->framed, msg);
	free(msg);
	if (!ok) {
		sctx->io_err = true;
	}
	return ok;
}

static bool rpc_emit_array_chunk(RZ_NONNULL RpcStreamCtx *sctx, ut64 seq, ut64 chunk_offset, ut64 count, RZ_NONNULL const char *arr_json) {
	PJ *pj = pj_new();
	if (!pj) {
		sctx->io_err = true;
		return false;
	}
	pj_o(pj);
	pj_ks(pj, "jsonrpc", "2.0");
	pj_ks(pj, "method", "rizin.chunk");
	pj_ko(pj, "params");
	pj_k(pj, "request_id");
	if (!sctx->req_id || sctx->req_id->type == RZ_JSON_NULL) {
		pj_null(pj);
	} else {
		rz_json_to_pj(sctx->req_id, pj, false);
	}
	pj_kn(pj, "seq", seq);
	pj_kn(pj, "offset", chunk_offset);
	pj_kn(pj, "count", count);
	pj_k(pj, "data");
	pj_j(pj, arr_json);
	pj_end(pj);
	pj_end(pj);

	char *msg = pj_drain(pj);
	if (!msg) {
		sctx->io_err = true;
		return false;
	}
	bool ok = rpc_write_frame(sctx->out, sctx->framed, msg);
	free(msg);
	if (!ok) {
		sctx->io_err = true;
	}
	return ok;
}

static void rpc_write_json_projected(RZ_NONNULL PJ *pj, RZ_NONNULL const RzJson *node,
	RZ_NULLABLE const char *const *fields, size_t n_fields) {
	if (!fields || n_fields == 0 || node->type != RZ_JSON_OBJECT) {
		rz_json_to_pj(node, pj, false);
		return;
	}
	if (n_fields > RPC_MAX_FIELDS) {
		n_fields = RPC_MAX_FIELDS;
	}
	const RzJson *matched[RPC_MAX_FIELDS] = { 0 };
	size_t found = 0;
	for (const RzJson *child = node->children.first; child && found < n_fields; child = child->next) {
		if (!child->key) {
			continue;
		}
		for (size_t i = 0; i < n_fields; i++) {
			if (!matched[i] && child->key[0] == fields[i][0] && !strcmp(child->key, fields[i])) {
				matched[i] = child;
				found++;
				break;
			}
		}
	}
	pj_o(pj);
	for (size_t i = 0; i < n_fields; i++) {
		if (matched[i]) {
			rz_json_to_pj(matched[i], pj, true);
		}
	}
	pj_end(pj);
}

static bool rpc_extract_common_opts(RZ_NONNULL const RzJson *params, RZ_NONNULL RpcCmdParams *opts) {
	const RzJson *mb_node = rz_json_get(params, "max_bytes");
	if (mb_node) {
		if (mb_node->type != RZ_JSON_INTEGER || mb_node->num.s_value < 0) {
			return false;
		}
		opts->max_bytes = (ut64)mb_node->num.s_value;
	}
	const RzJson *off_node = rz_json_get(params, "offset");
	if (off_node) {
		if (off_node->type != RZ_JSON_INTEGER || off_node->num.s_value < 0) {
			return false;
		}
		opts->page_offset = (ut64)off_node->num.s_value;
		opts->has_page_opts = true;
	}
	const RzJson *lim_node = rz_json_get(params, "limit");
	if (lim_node) {
		if (lim_node->type != RZ_JSON_INTEGER || lim_node->num.s_value < 0) {
			return false;
		}
		opts->page_limit = (ut64)lim_node->num.s_value;
		opts->has_page_limit = true;
		opts->has_page_opts = true;
	}
	const RzJson *fields_node = rz_json_get(params, "fields");
	if (fields_node) {
		if (fields_node->type != RZ_JSON_ARRAY) {
			return false;
		}
		for (const RzJson *it = fields_node->children.first; it; it = it->next) {
			if (it->type != RZ_JSON_STRING || RZ_STR_ISEMPTY(it->str_value)) {
				return false;
			}
			bool dup = false;
			for (size_t i = 0; i < opts->n_fields; i++) {
				if (RZ_STR_EQ(opts->fields[i], it->str_value)) {
					dup = true;
					break;
				}
			}
			if (!dup) {
				if (opts->n_fields >= RPC_MAX_FIELDS) {
					return false;
				}
				opts->fields[opts->n_fields++] = it->str_value;
			}
		}
		if (opts->n_fields > 0) {
			opts->has_page_opts = true;
		}
	}
	const RzJson *stream_node = rz_json_get(params, "stream");
	if (stream_node) {
		if (stream_node->type != RZ_JSON_BOOLEAN) {
			return false;
		}
		opts->stream = (bool)stream_node->num.u_value;
	}
	opts->chunk_bytes = RPC_DEFAULT_CHUNK_BYTES;
	const RzJson *cb_node = rz_json_get(params, "chunk_bytes");
	if (cb_node) {
		if (cb_node->type != RZ_JSON_INTEGER || cb_node->num.s_value <= 0) {
			return false;
		}
		ut64 req_cb = (ut64)cb_node->num.s_value;
		if (req_cb < RPC_MIN_CHUNK_BYTES) {
			req_cb = RPC_MIN_CHUNK_BYTES;
		} else if (req_cb > RPC_MAX_CHUNK_BYTES) {
			req_cb = RPC_MAX_CHUNK_BYTES;
		}
		opts->chunk_bytes = (size_t)req_cb;
	}
	return true;
}

static bool rpc_extract_cmd_param(RZ_NULLABLE const RzJson *params, RZ_NONNULL RZ_OUT RpcCmdParams *opts) {
	memset(opts, 0, sizeof(*opts));
	opts->chunk_bytes = RPC_DEFAULT_CHUNK_BYTES;
	if (!params) {
		return false;
	}
	if (params->type == RZ_JSON_STRING) {
		opts->cmd = params->str_value;
		return opts->cmd != NULL;
	}
	if (params->type == RZ_JSON_OBJECT) {
		const RzJson *cmd_node = rz_json_get(params, "cmd");
		if (!cmd_node || cmd_node->type != RZ_JSON_STRING || !cmd_node->str_value) {
			return false;
		}
		opts->cmd = cmd_node->str_value;
		return rpc_extract_common_opts(params, opts);
	}
	return false;
}

static void rpc_write_page_meta(RZ_NONNULL PJ *pj, ut64 page_offset, ut64 total, ut64 returned, bool has_more) {
	pj_ko(pj, "page");
	pj_kn(pj, "offset", page_offset);
	pj_kn(pj, "total", total);
	pj_kn(pj, "returned", returned);
	pj_kb(pj, "has_more", has_more);
	pj_kn(pj, "next_offset", page_offset + returned);
	pj_end(pj);
}

static void rpc_write_text_stream_or_inline(RZ_NONNULL PJ *pj, RZ_NULLABLE const char *text, size_t text_len,
	ut64 max_bytes, bool want_stream, size_t chunk_bytes, RZ_NULLABLE RpcStreamCtx *sctx,
	RZ_NONNULL RZ_OUT bool *truncated_out) {
	const char *s = text ? text : "";
	size_t emit_len = text_len;
	bool truncated = false;
	if (max_bytes > 0 && emit_len > max_bytes) {
		emit_len = rpc_utf8_prefix_len(s, emit_len, (size_t)max_bytes);
		truncated = true;
	}
	*truncated_out = truncated;
	pj_kb(pj, "truncated", truncated);
	if (truncated) {
		pj_kn(pj, "total_bytes", (ut64)text_len);
	}
	if (want_stream && sctx && sctx->out) {
		ut64 seq = 0;
		size_t pos = 0;
		while (pos < emit_len) {
			size_t rem = emit_len - pos;
			size_t step = rem > chunk_bytes ? rpc_utf8_prefix_len(s + pos, rem, chunk_bytes) : rem;
			if (step == 0) {
				step = rem > chunk_bytes ? chunk_bytes : rem;
			}
			if (!rpc_emit_text_chunk(sctx, seq, s + pos, step)) {
				break;
			}
			seq++;
			pos += step;
		}
		pj_kb(pj, "streamed", true);
		pj_kn(pj, "chunks", seq);
		if (!truncated) {
			pj_kn(pj, "total_bytes", (ut64)text_len);
		}
		pj_ks(pj, "output", "");
		return;
	}
	if (truncated) {
		char *copy = malloc(emit_len + 1);
		if (copy) {
			memcpy(copy, s, emit_len);
			copy[emit_len] = '\0';
			pj_ks(pj, "output", copy);
			free(copy);
		} else {
			pj_ks(pj, "output", "");
		}
	} else {
		pj_ks(pj, "output", s);
	}
}

static void rpc_write_cmdj_array(RZ_NONNULL PJ *pj, RZ_NONNULL const RzJson *arr, size_t orig_len,
	RZ_NONNULL const RpcCmdParams *opts, RZ_NULLABLE RpcStreamCtx *sctx) {
	const ut64 total = (ut64)arr->children.count;
	const ut64 start_off = opts->page_offset;
	const ut64 limit = opts->page_limit;
	const ut64 max_bytes = opts->max_bytes;
	const bool do_stream = opts->stream && sctx && sctx->out;

	const RzJson *it = arr->children.first;
	ut64 skipped = 0;
	while (it && skipped < start_off) {
		it = it->next;
		skipped++;
	}

	ut64 returned = 0;
	bool has_more = false;
	ut64 total_budget = 2; // "[]"

	if (do_stream) {
		ut64 seq = 0;
		ut64 chunk_start = start_off;
		ut64 chunk_count = 0;
		size_t chunk_used = 2;
		PJ *chunk_pj = pj_new();
		PJ *item_pj = pj_new();
		if (chunk_pj) {
			pj_a(chunk_pj);
		}
		for (; it && item_pj; it = it->next) {
			if (opts->has_page_limit && returned >= limit) {
				has_more = true;
				break;
			}
			pj_reset(item_pj);
			rpc_write_json_projected(item_pj, it, opts->fields, opts->n_fields);
			const char *item_str = pj_string(item_pj);
			size_t item_len = item_str ? strlen(item_str) : 0;
			size_t total_need = item_len + (returned > 0 ? 1 : 0);
			if (max_bytes > 0 && total_budget + total_need > max_bytes) {
				has_more = true;
				break;
			}
			size_t chunk_need = item_len + (chunk_count > 0 ? 1 : 0);
			if (chunk_pj && chunk_count > 0 && chunk_used + chunk_need > opts->chunk_bytes) {
				pj_end(chunk_pj);
				const char *arr_str = pj_string(chunk_pj);
				bool ok = rpc_emit_array_chunk(sctx, seq, chunk_start, chunk_count, arr_str ? arr_str : "[]");
				seq++;
				chunk_start = start_off + returned;
				chunk_count = 0;
				chunk_used = 2;
				chunk_need = item_len;
				if (!ok) {
					break;
				}
				pj_reset(chunk_pj);
				pj_a(chunk_pj);
			}
			if (chunk_pj && item_str) {
				pj_j(chunk_pj, item_str);
				chunk_used += chunk_need;
				chunk_count++;
			}
			total_budget += total_need;
			returned++;
		}
		pj_free(item_pj);
		if (chunk_pj) {
			if (chunk_count > 0 && !sctx->io_err) {
				pj_end(chunk_pj);
				const char *arr_str = pj_string(chunk_pj);
				if (rpc_emit_array_chunk(sctx, seq, chunk_start, chunk_count, arr_str ? arr_str : "[]")) {
					seq++;
				}
			}
			pj_free(chunk_pj);
		}
		pj_kb(pj, "truncated", has_more);
		pj_kb(pj, "streamed", true);
		pj_kn(pj, "chunks", seq);
		pj_kn(pj, "total_bytes", (ut64)orig_len);
		rpc_write_page_meta(pj, start_off, total, returned, has_more);
		pj_kb(pj, "json_valid", true);
		pj_ka(pj, "data");
		pj_end(pj);
		return;
	}

	PJ *arr_pj = pj_new();
	if (!arr_pj) {
		pj_kb(pj, "truncated", false);
		pj_kb(pj, "json_valid", false);
		pj_ks(pj, "output", "");
		return;
	}
	PJ *item_pj = max_bytes > 0 ? pj_new() : NULL;
	pj_a(arr_pj);
	for (; it; it = it->next) {
		if (opts->has_page_limit && returned >= limit) {
			has_more = true;
			break;
		}
		if (max_bytes > 0) {
			if (!item_pj) {
				break;
			}
			pj_reset(item_pj);
			rpc_write_json_projected(item_pj, it, opts->fields, opts->n_fields);
			const char *item_str = pj_string(item_pj);
			size_t item_len = item_str ? strlen(item_str) : 0;
			size_t needed = item_len + (returned > 0 ? 1 : 0);
			if (total_budget + needed > max_bytes) {
				has_more = true;
				break;
			}
			if (item_str) {
				pj_j(arr_pj, item_str);
			}
			total_budget += needed;
		} else {
			rpc_write_json_projected(arr_pj, it, opts->fields, opts->n_fields);
		}
		returned++;
	}
	pj_free(item_pj);
	pj_end(arr_pj);

	pj_kb(pj, "truncated", has_more);
	if (has_more) {
		pj_kn(pj, "total_bytes", (ut64)orig_len);
	}
	if (opts->has_page_opts || has_more || max_bytes > 0) {
		rpc_write_page_meta(pj, start_off, total, returned, has_more);
	}
	pj_kb(pj, "json_valid", true);
	pj_k(pj, "data");
	const char *arr_str = pj_string(arr_pj);
	pj_j(pj, arr_str ? arr_str : "[]");
	pj_free(arr_pj);
}

static void rpc_write_cmdj_payload(RZ_NONNULL PJ *pj, RZ_NULLABLE char *out, size_t text_len,
	RZ_NONNULL const RpcCmdParams *opts, RZ_NULLABLE RpcStreamCtx *sctx) {
	const char *text = out ? out : "";
	if (!out || !rz_json_validate(text)) {
		bool truncated = false;
		pj_kb(pj, "json_valid", false);
		rpc_write_text_stream_or_inline(pj, text, text_len, opts->max_bytes,
			opts->stream, opts->chunk_bytes, sctx, &truncated);
		return;
	}

	const bool need_parse = opts->has_page_opts || opts->max_bytes > 0 || (opts->stream && sctx && sctx->out);
	if (!need_parse) {
		size_t start = 0;
		while (start < text_len && rpc_is_json_ws(out[start])) {
			start++;
		}
		size_t end = text_len;
		while (end > start && rpc_is_json_ws(out[end - 1])) {
			end--;
		}
		size_t span_len = end - start;
		if (!memchr(out + start, '\n', span_len) && !memchr(out + start, '\r', span_len)) {
			out[end] = '\0';
			pj_kb(pj, "truncated", false);
			pj_kb(pj, "json_valid", true);
			pj_k(pj, "data");
			pj_j(pj, out + start);
			return;
		}
	}

	RzJson *parsed = rz_json_parse(out);
	if (!parsed) {
		bool truncated = false;
		pj_kb(pj, "json_valid", false);
		rpc_write_text_stream_or_inline(pj, text, strlen(text), opts->max_bytes,
			opts->stream, opts->chunk_bytes, sctx, &truncated);
		return;
	}

	if (parsed->type == RZ_JSON_ARRAY) {
		rpc_write_cmdj_array(pj, parsed, text_len, opts, sctx);
		rz_json_free(parsed);
		return;
	}

	// Non-array JSON value (object/scalar): apply field projection if requested.
	PJ *val_pj = pj_new();
	if (!val_pj) {
		rz_json_free(parsed);
		pj_kb(pj, "truncated", false);
		pj_kb(pj, "json_valid", false);
		pj_ks(pj, "output", "");
		return;
	}
	rpc_write_json_projected(val_pj, parsed, opts->fields, opts->n_fields);
	rz_json_free(parsed);
	const char *compact = pj_string(val_pj);
	size_t compact_len = compact ? strlen(compact) : 0;

	if (opts->stream && sctx && sctx->out) {
		bool truncated = false;
		pj_kb(pj, "json_valid", !(opts->max_bytes > 0 && compact_len > opts->max_bytes));
		rpc_write_text_stream_or_inline(pj, compact, compact_len, opts->max_bytes,
			true, opts->chunk_bytes, sctx, &truncated);
		pj_free(val_pj);
		return;
	}

	if (opts->max_bytes > 0 && compact_len > opts->max_bytes) {
		bool truncated = false;
		pj_kb(pj, "json_valid", false);
		rpc_write_text_stream_or_inline(pj, compact, compact_len, opts->max_bytes,
			false, opts->chunk_bytes, NULL, &truncated);
		pj_free(val_pj);
		return;
	}

	pj_kb(pj, "truncated", false);
	pj_kb(pj, "json_valid", true);
	pj_k(pj, "data");
	pj_j(pj, compact ? compact : "null");
	pj_free(val_pj);
}

static RzCmdStatus rpc_exec_cmd_into_pj(RZ_NONNULL RzCore *core, RZ_NONNULL const RpcCmdParams *opts,
	bool want_json, RZ_NULLABLE PJ *pj, RZ_NULLABLE RpcStreamCtx *sctx, RZ_NULLABLE RZ_OUT bool *should_exit) {
	RzCmdStatus cmd_status = RZ_CMD_STATUS_OK;
	char *out = rz_core_cmd_str_status(core, opts->cmd, &cmd_status);
	if (cmd_status == RZ_CMD_STATUS_EXIT && should_exit) {
		*should_exit = true;
	}
	size_t text_len = out ? strlen(out) : 0;

	if (pj) {
		pj_o(pj);
		pj_ki(pj, "status", (int)cmd_status);
		pj_ks(pj, "status_str", rz_cmd_status_tostring(cmd_status));
		pj_kn(pj, "offset", core->offset);
		if (want_json) {
			rpc_write_cmdj_payload(pj, out, text_len, opts, sctx);
		} else {
			bool truncated = false;
			rpc_write_text_stream_or_inline(pj, out, text_len, opts->max_bytes,
				opts->stream, opts->chunk_bytes, sctx, &truncated);
		}
		pj_end(pj);
	}
	free(out);
	return cmd_status;
}

static RZ_OWN char *rpc_handle_io_read(RZ_NONNULL RzCore *core, RZ_NULLABLE const RzJson *id_node,
	RZ_NULLABLE const RzJson *params, bool is_notification) {
	if (!params || params->type != RZ_JSON_OBJECT) {
		return is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_PARAMS, "Expected {addr, size} object");
	}
	ut64 addr = 0;
	ut64 size = 0;
	if (!rpc_parse_ut64_node(rz_json_get(params, "addr"), &addr) ||
		!rpc_parse_ut64_node(rz_json_get(params, "size"), &size) ||
		size == 0 || size > RPC_MAX_IO_BYTES || UT64_ADD_OVFCHK(addr, size)) {
		return is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_PARAMS, "Invalid addr or size (1..1048576)");
	}
	if (!core->io) {
		return is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INTERNAL_ERROR, "No active IO");
	}
	ut8 *buf = calloc(1, (size_t)size);
	if (!buf) {
		return NULL;
	}
	bool mapped = rz_io_read_at_mapped(core->io, addr, buf, (size_t)size);
	char *b64 = NULL;
	if (!is_notification) {
		b64 = rz_base64_encode_dyn(buf, (size_t)size);
	}
	free(buf);
	if (is_notification) {
		return NULL;
	}
	if (!b64) {
		return rpc_make_error(id_node, RPC_ERR_INTERNAL_ERROR, "Base64 encode failed");
	}
	PJ *pj = pj_new();
	if (!pj) {
		free(b64);
		return NULL;
	}
	pj_o(pj);
	pj_ks(pj, "jsonrpc", "2.0");
	rpc_write_id(pj, id_node);
	pj_ko(pj, "result");
	pj_kn(pj, "addr", addr);
	pj_kn(pj, "size", size);
	pj_kb(pj, "mapped", mapped);
	pj_ks(pj, "data_b64", b64);
	pj_end(pj);
	pj_end(pj);
	free(b64);
	return pj_drain(pj);
}

static bool rpc_is_valid_base64(RZ_NONNULL const char *s, size_t len) {
	if (len == 0 || (len % 4) != 0) {
		return false;
	}
	size_t pad = 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '=') {
			pad++;
			if (pad > 2 || i < len - 2) {
				return false;
			}
			continue;
		}
		if (pad > 0) {
			return false;
		}
		bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '+' || c == '/';
		if (!ok) {
			return false;
		}
	}
	return true;
}

static RZ_OWN char *rpc_handle_io_write(RZ_NONNULL RzCore *core, RZ_NULLABLE const RzJson *id_node,
	RZ_NULLABLE const RzJson *params, bool is_notification) {
	if (!params || params->type != RZ_JSON_OBJECT) {
		return is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_PARAMS, "Expected {addr, data_b64} object");
	}
	ut64 addr = 0;
	const RzJson *b64_node = rz_json_get(params, "data_b64");
	if (!rpc_parse_ut64_node(rz_json_get(params, "addr"), &addr) ||
		!b64_node || b64_node->type != RZ_JSON_STRING || RZ_STR_ISEMPTY(b64_node->str_value)) {
		return is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_PARAMS, "Invalid addr or data_b64");
	}
	size_t b64_len = strlen(b64_node->str_value);
	// Reject oversized or non-RFC-4648 base64 inputs before allocation.
	if (b64_len > ((RPC_MAX_IO_BYTES / 3u) + 2u) * 4u) {
		return is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_PARAMS, "data_b64 exceeds 1 MiB limit");
	}
	if (!rpc_is_valid_base64(b64_node->str_value, b64_len)) {
		return is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_PARAMS, "Invalid base64 payload");
	}
	size_t max_decoded = 1 + (3 * (b64_len / 4)) + (3 * ((b64_len % 4) + 1)) / 4;
	ut8 *buf = malloc(max_decoded);
	if (!buf) {
		return NULL;
	}
	st64 decoded_len = rz_base64_decode(buf, b64_node->str_value, (st64)b64_len);
	if (decoded_len <= 0 || (ut64)decoded_len > RPC_MAX_IO_BYTES || UT64_ADD_OVFCHK(addr, (ut64)decoded_len)) {
		free(buf);
		return is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_PARAMS, "Invalid base64 payload");
	}
	if (!core->io) {
		free(buf);
		return is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INTERNAL_ERROR, "No active IO");
	}
	bool written = rz_io_write_at(core->io, addr, buf, (size_t)decoded_len);
	free(buf);
	if (is_notification) {
		return NULL;
	}
	PJ *pj = pj_new();
	if (!pj) {
		return NULL;
	}
	pj_o(pj);
	pj_ks(pj, "jsonrpc", "2.0");
	rpc_write_id(pj, id_node);
	pj_ko(pj, "result");
	pj_kn(pj, "addr", addr);
	pj_kn(pj, "size", (ut64)decoded_len);
	pj_kb(pj, "written", written);
	pj_end(pj);
	pj_end(pj);
	return pj_drain(pj);
}

static RZ_OWN char *rpc_handle_batch(RZ_NONNULL RzCore *core, RZ_NULLABLE const RzJson *id_node,
	RZ_NULLABLE const RzJson *params, bool is_notification, RZ_NULLABLE RZ_OUT bool *should_exit) {
	const RzJson *cmds_node = NULL;
	bool stop_on_error = false;
	bool want_json = false;
	RpcCmdParams opts = { 0 };
	opts.chunk_bytes = RPC_DEFAULT_CHUNK_BYTES;

	if (params && params->type == RZ_JSON_ARRAY) {
		cmds_node = params;
	} else if (params && params->type == RZ_JSON_OBJECT) {
		cmds_node = rz_json_get(params, "cmds");
		const RzJson *soe = rz_json_get(params, "stop_on_error");
		if (soe && soe->type == RZ_JSON_BOOLEAN) {
			stop_on_error = (bool)soe->num.u_value;
		}
		const RzJson *jn = rz_json_get(params, "json");
		if (jn && jn->type == RZ_JSON_BOOLEAN) {
			want_json = (bool)jn->num.u_value;
		}
		if (!rpc_extract_common_opts(params, &opts)) {
			return is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_PARAMS, "Invalid batch options");
		}
		opts.stream = false; // batch results are always inline in results[]
	}

	if (!cmds_node || cmds_node->type != RZ_JSON_ARRAY ||
		cmds_node->children.count == 0 || cmds_node->children.count > RPC_MAX_BATCH_CMDS) {
		return is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_PARAMS, "Expected cmds array (1..256 strings)");
	}
	for (const RzJson *it = cmds_node->children.first; it; it = it->next) {
		if (it->type != RZ_JSON_STRING || !it->str_value) {
			return is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_PARAMS, "All batch cmds entries must be strings");
		}
	}

	PJ *pj = NULL;
	if (!is_notification) {
		pj = pj_new();
		if (!pj) {
			return NULL;
		}
		pj_o(pj);
		pj_ks(pj, "jsonrpc", "2.0");
		rpc_write_id(pj, id_node);
		pj_ko(pj, "result");
		pj_ka(pj, "results");
	}

	size_t executed = 0;
	bool stopped = false;
	for (const RzJson *it = cmds_node->children.first; it; it = it->next) {
		bool item_exit = false;
		opts.cmd = it->str_value;
		RzCmdStatus st = rpc_exec_cmd_into_pj(core, &opts, want_json, pj, NULL, &item_exit);
		executed++;
		if (item_exit) {
			if (should_exit) {
				*should_exit = true;
			}
			break;
		}
		if (stop_on_error && st != RZ_CMD_STATUS_OK) {
			stopped = true;
			break;
		}
	}

	if (!pj) {
		return NULL;
	}
	pj_end(pj); // results
	pj_kn(pj, "executed", (ut64)executed);
	pj_kb(pj, "stopped_on_error", stopped);
	pj_kn(pj, "offset", core->offset);
	pj_end(pj); // result
	pj_end(pj); // root
	return pj_drain(pj);
}

static RZ_OWN char *rpc_dispatch_ex(RZ_NONNULL RzCore *core, RZ_NONNULL const char *request_json,
	RZ_NULLABLE RZ_OUT bool *should_exit, RZ_NULLABLE FILE *stream_out, bool stream_framed,
	RZ_NULLABLE RZ_OUT bool *stream_io_err) {
	rz_return_val_if_fail(core && request_json, NULL);
	if (should_exit) {
		*should_exit = false;
	}
	if (stream_io_err) {
		*stream_io_err = false;
	}

	if (!rz_json_validate(request_json)) {
		return rpc_make_error(NULL, RPC_ERR_PARSE_ERROR, "Parse error");
	}
	char *mutable_copy = rz_str_dup(request_json);
	if (!mutable_copy) {
		return NULL;
	}
	RzJson *req = rz_json_parse(mutable_copy);
	if (!req) {
		free(mutable_copy);
		return rpc_make_error(NULL, RPC_ERR_PARSE_ERROR, "Parse error");
	}
	if (req->type != RZ_JSON_OBJECT) {
		rz_json_free(req);
		free(mutable_copy);
		return rpc_make_error(NULL, RPC_ERR_INVALID_REQUEST, "Invalid Request");
	}

	const RzJson *id_node = rz_json_get(req, "id");
	if (!rpc_is_valid_id(id_node)) {
		rz_json_free(req);
		free(mutable_copy);
		return rpc_make_error(NULL, RPC_ERR_INVALID_REQUEST, "Invalid Request");
	}
	const bool is_notification = (id_node == NULL);
	const RzJson *method_node = rz_json_get(req, "method");
	if (!method_node || method_node->type != RZ_JSON_STRING || RZ_STR_ISEMPTY(method_node->str_value)) {
		char *err = is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_REQUEST, "Missing or invalid method");
		rz_json_free(req);
		free(mutable_copy);
		return err;
	}

	const char *method = method_node->str_value;
	const RzJson *params = rz_json_get(req, "params");
	char *resp = NULL;

	if (RZ_STR_EQ(method, "ping") || RZ_STR_EQ(method, "rizin.ping")) {
		if (!is_notification) {
			PJ *pj = pj_new();
			if (pj) {
				pj_o(pj);
				pj_ks(pj, "jsonrpc", "2.0");
				rpc_write_id(pj, id_node);
				pj_ko(pj, "result");
				pj_kb(pj, "pong", true);
				pj_ks(pj, "version", RZ_VERSION);
				pj_ka(pj, "capabilities");
				pj_s(pj, "ping");
				pj_s(pj, "cmd");
				pj_s(pj, "cmdj");
				pj_s(pj, "cmdj.paginate");
				pj_s(pj, "stream");
				pj_s(pj, "batch");
				pj_s(pj, "io.read");
				pj_s(pj, "io.write");
				pj_s(pj, "quit");
				pj_end(pj);
				pj_end(pj);
				pj_end(pj);
				resp = pj_drain(pj);
			}
		}
	} else if (RZ_STR_EQ(method, "quit") || RZ_STR_EQ(method, "shutdown")) {
		if (should_exit) {
			*should_exit = true;
		}
		if (!is_notification) {
			PJ *pj = pj_new();
			if (pj) {
				pj_o(pj);
				pj_ks(pj, "jsonrpc", "2.0");
				rpc_write_id(pj, id_node);
				pj_ko(pj, "result");
				pj_kb(pj, "ok", true);
				pj_end(pj);
				pj_end(pj);
				resp = pj_drain(pj);
			}
		}
	} else if (RZ_STR_EQ(method, "cmd") || RZ_STR_EQ(method, "rizin.cmd") ||
		RZ_STR_EQ(method, "cmdj") || RZ_STR_EQ(method, "rizin.cmdj")) {
		const bool want_json = RZ_STR_EQ(method, "cmdj") || RZ_STR_EQ(method, "rizin.cmdj");
		RpcCmdParams opts = { 0 };
		if (!rpc_extract_cmd_param(params, &opts)) {
			resp = is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_PARAMS, "Expected string or {cmd} params");
		} else if (is_notification) {
			opts.stream = false;
			(void)rpc_exec_cmd_into_pj(core, &opts, want_json, NULL, NULL, should_exit);
		} else {
			RpcStreamCtx sctx = {
				.out = stream_out,
				.framed = stream_framed,
				.req_id = id_node,
				.io_err = false,
			};
			PJ *pj = pj_new();
			if (pj) {
				pj_o(pj);
				pj_ks(pj, "jsonrpc", "2.0");
				rpc_write_id(pj, id_node);
				pj_k(pj, "result");
				(void)rpc_exec_cmd_into_pj(core, &opts, want_json, pj,
					(opts.stream && stream_out) ? &sctx : NULL, should_exit);
				pj_end(pj);
				resp = pj_drain(pj);
			}
			if (stream_io_err && sctx.io_err) {
				*stream_io_err = true;
			}
		}
	} else if (RZ_STR_EQ(method, "batch") || RZ_STR_EQ(method, "rizin.batch")) {
		resp = rpc_handle_batch(core, id_node, params, is_notification, should_exit);
	} else if (RZ_STR_EQ(method, "io.read") || RZ_STR_EQ(method, "rizin.io.read")) {
		resp = rpc_handle_io_read(core, id_node, params, is_notification);
	} else if (RZ_STR_EQ(method, "io.write") || RZ_STR_EQ(method, "rizin.io.write")) {
		resp = rpc_handle_io_write(core, id_node, params, is_notification);
	} else {
		resp = is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_METHOD_NOT_FOUND, "Method not found");
	}

	rz_json_free(req);
	free(mutable_copy);
	return resp;
}

/**
 * \brief Dispatch a single JSON-RPC 2.0 request against \p core.
 *
 * Supported methods:
 * - `ping` / `rizin.ping`: returns `{pong: true, version: "...", capabilities: [...]}`
 * - `cmd` / `rizin.cmd`: executes command string (`params` as string or
 *   `{cmd, max_bytes, stream, chunk_bytes}`), returns `{output, status, status_str, truncated, offset}`
 *   (plus `total_bytes` on truncation/streaming; emits `rizin.chunk` notifications when `stream: true`
 *   in `rz_core_rpc_loop()`)
 * - `cmdj` / `rizin.cmdj`: executes command string, validates strict RFC 8259 JSON, and embeds
 *   the JSON value in `data` (`json_valid: true`) or falls back to `output` (`json_valid: false`).
 *   Supports `offset`, `limit`, `fields` (up to 64 unique keys), element-boundary `max_bytes`
 *   (preserving valid JSON arrays with `page: {offset, total, returned, has_more, next_offset}`),
 *   and `stream` / `chunk_bytes` (`rizin.chunk` array/text notifications).
 * - `batch` / `rizin.batch`: executes an array of commands (`params` as `[...]` or
 *   `{cmds, stop_on_error, json, max_bytes, offset, limit, fields}`), returning
 *   `{results, executed, stopped_on_error, offset}`
 * - `io.read` / `rizin.io.read`: reads `1..1048576` raw bytes at `addr` as base64 (`{addr, size, mapped, data_b64}`)
 * - `io.write` / `rizin.io.write`: writes base64 payload at `addr` (`{addr, size, written}`)
 * - `quit` / `shutdown`: sets `*should_exit = true` and returns `{ok: true}`
 *
 * \param core The RzCore instance.
 * \param request_json Raw JSON-RPC 2.0 request text.
 * \param should_exit Optional output flag set to true on `quit`/`shutdown` or `RZ_CMD_STATUS_EXIT`.
 * \return Owned JSON-RPC 2.0 response string, or NULL for notifications (no `id` field) or OOM.
 */
RZ_API RZ_OWN char *rz_core_rpc_dispatch(RZ_NONNULL RzCore *core, RZ_NONNULL const char *request_json, RZ_NULLABLE RZ_OUT bool *should_exit) {
	return rpc_dispatch_ex(core, request_json, should_exit, NULL, false, NULL);
}

static RZ_OWN char *rpc_read_line(RZ_NONNULL FILE *in, RZ_NONNULL RZ_OUT bool *err_out) {
	*err_out = false;
	size_t cap = RPC_LINE_INIT_CAP;
	size_t len = 0;
	char *buf = malloc(cap);
	if (!buf) {
		*err_out = true;
		return NULL;
	}
	for (;;) {
		size_t avail = cap - len;
		if (avail <= 1) {
			if (cap >= RPC_MAX_FRAME_BYTES) {
				free(buf);
				*err_out = true;
				return NULL;
			}
			size_t next_cap = cap * 2;
			if (next_cap > RPC_MAX_FRAME_BYTES) {
				next_cap = RPC_MAX_FRAME_BYTES;
			}
			char *grown = realloc(buf, next_cap);
			if (!grown) {
				free(buf);
				*err_out = true;
				return NULL;
			}
			buf = grown;
			cap = next_cap;
			avail = cap - len;
		}
		int chunk_cap = avail > (size_t)INT_MAX ? INT_MAX : (int)avail;
		errno = 0;
		if (!fgets(buf + len, chunk_cap, in)) {
			if (ferror(in)) {
				if (errno == EINTR) {
					clearerr(in);
					continue;
				}
				free(buf);
				*err_out = true;
				return NULL;
			}
			break;
		}
		size_t got = strlen(buf + len);
		if (got == 0) {
			// Embedded NUL byte in line stream.
			free(buf);
			*err_out = true;
			return NULL;
		}
		len += got;
		if (buf[len - 1] == '\n') {
			break;
		}
	}
	if (len == 0) {
		free(buf);
		return NULL;
	}
	buf[len] = '\0';
	return buf;
}

static bool rpc_read_exact(RZ_NONNULL FILE *in, RZ_NONNULL RZ_OUT char *dst, size_t nbytes) {
	size_t got = 0;
	while (got < nbytes) {
		errno = 0;
		size_t r = fread(dst + got, 1, nbytes - got, in);
		if (r > 0) {
			got += r;
			continue;
		}
		if (ferror(in) && errno == EINTR) {
			clearerr(in);
			continue;
		}
		return false;
	}
	return true;
}

static bool rpc_parse_content_length(RZ_NONNULL const char *val, RZ_NONNULL RZ_OUT ut64 *len_out) {
	const char *p = val;
	while (*p == ' ' || *p == '\t') {
		p++;
	}
	if (!isdigit((unsigned char)*p)) {
		return false;
	}
	errno = 0;
	char *end = NULL;
	unsigned long long parsed = strtoull(p, &end, 10);
	if (errno != 0 || end == p) {
		return false;
	}
	while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') {
		end++;
	}
	if (*end != '\0' || parsed == 0 || parsed > RPC_MAX_FRAME_BYTES) {
		return false;
	}
	*len_out = (ut64)parsed;
	return true;
}

static bool rpc_is_header_start(RZ_NONNULL const char *line) {
	return !rz_str_ncasecmp(line, "Content-Length:", 15) ||
		!rz_str_ncasecmp(line, "Content-Type:", 13);
}

static RZ_OWN char *rpc_read_message(RZ_NONNULL FILE *in, RZ_NONNULL RZ_OUT bool *framed_out, RZ_NONNULL RZ_OUT bool *err_out) {
	*framed_out = false;
	*err_out = false;
	for (;;) {
		char *line = rpc_read_line(in, err_out);
		if (!line) {
			return NULL;
		}
		const char *p = line;
		while (*p && isspace((unsigned char)*p)) {
			p++;
		}
		if (*p == '\0') {
			free(line);
			continue;
		}
		if (rpc_is_header_start(p)) {
			*framed_out = true;
			bool has_length = false;
			ut64 content_len = 0;
			ut32 header_count = 0;
			char *cur = line;
			const char *cur_p = p;
			for (;;) {
				if (++header_count > RPC_MAX_HEADERS) {
					free(cur);
					*err_out = true;
					return NULL;
				}
				if (!rz_str_ncasecmp(cur_p, "Content-Length:", 15)) {
					ut64 parsed_len = 0;
					if (!rpc_parse_content_length(cur_p + 15, &parsed_len) ||
						(has_length && parsed_len != content_len)) {
						free(cur);
						*err_out = true;
						return NULL;
					}
					content_len = parsed_len;
					has_length = true;
				}
				free(cur);
				cur = rpc_read_line(in, err_out);
				if (!cur) {
					*err_out = true;
					return NULL;
				}
				if (cur[0] == '\n' || (cur[0] == '\r' && cur[1] == '\n')) {
					free(cur);
					break;
				}
				cur_p = cur;
				while (*cur_p == ' ' || *cur_p == '\t') {
					cur_p++;
				}
			}
			if (!has_length) {
				*err_out = true;
				return NULL;
			}
			char *payload = malloc((size_t)content_len + 1);
			if (!payload) {
				*err_out = true;
				return NULL;
			}
			if (!rpc_read_exact(in, payload, (size_t)content_len)) {
				free(payload);
				*err_out = true;
				return NULL;
			}
			if (memchr(payload, '\0', (size_t)content_len)) {
				free(payload);
				*err_out = true;
				return NULL;
			}
			payload[content_len] = '\0';
			return payload;
		}
		return line;
	}
}

/**
 * \brief Run a synchronous JSON-RPC 2.0 request/response loop over \p in and \p out.
 *
 * Accepts both newline-delimited JSON (NDJSON) and `Content-Length: N\r\n\r\n`
 * LSP-style framed messages (with headers in any order), replying in the matching
 * framing format. Retries `EINTR` on idle reads and ignores idle `SIGINT` on Unix
 * so late-arriving cancel signals between requests do not terminate the session.
 *
 * \param core The RzCore instance.
 * \param in Input stream (e.g. `stdin`).
 * \param out Output stream (e.g. isolated `stdout`).
 * \return 0 on clean exit / EOF, non-zero on framing or I/O error.
 */
RZ_API int rz_core_rpc_loop(RZ_NONNULL RzCore *core, RZ_NONNULL FILE *in, RZ_NONNULL FILE *out) {
	rz_return_val_if_fail(core && in && out, 1);

#if __UNIX__
	// Keep idle SIGINT non-fatal between commands; rz_interrupt_break_push()
	// temporarily installs the active break handler while commands execute.
	rz_sys_signal(SIGINT, SIG_IGN);
#endif

	for (;;) {
		bool framed = false;
		bool read_err = false;
		char *req = rpc_read_message(in, &framed, &read_err);
		if (!req) {
			return read_err ? 1 : 0;
		}
		bool should_exit = false;
		bool stream_io_err = false;
		rz_interrupt_break_push(core->intr, NULL, NULL);
		char *resp = rpc_dispatch_ex(core, req, &should_exit, out, framed, &stream_io_err);
		rz_interrupt_break_pop(core->intr);
		free(req);
		if (stream_io_err) {
			free(resp);
			return 1;
		}
		if (resp) {
			bool ok = rpc_write_frame(out, framed, resp);
			free(resp);
			if (!ok) {
				return 1;
			}
		}
		if (should_exit) {
			break;
		}
	}
	return 0;
}
