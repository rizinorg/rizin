// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util/rz_json.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>

#define RPC_ERR_PARSE_ERROR      (-32700)
#define RPC_ERR_INVALID_REQUEST  (-32600)
#define RPC_ERR_METHOD_NOT_FOUND (-32601)
#define RPC_ERR_INVALID_PARAMS   (-32602)
#define RPC_MAX_FRAME_BYTES      (16u * 1024u * 1024u)
#define RPC_HEADER_BUF_LEN       256u
#define RPC_LINE_INIT_CAP        1024u

static void rpc_write_id(RZ_NONNULL PJ *pj, RZ_NULLABLE const RzJson *id_node) {
	pj_k(pj, "id");
	if (!id_node || id_node->type == RZ_JSON_NULL) {
		pj_null(pj);
	} else if (id_node->type == RZ_JSON_STRING) {
		pj_s(pj, id_node->str_value ? id_node->str_value : "");
	} else if (id_node->type == RZ_JSON_INTEGER) {
		pj_N(pj, id_node->num.s_value);
	} else {
		pj_null(pj);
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

static size_t rpc_utf8_prefix_len(RZ_NONNULL const char *s, size_t max_bytes) {
	size_t len = strlen(s);
	if (len <= max_bytes) {
		return len;
	}
	size_t n = max_bytes;
	while (n > 0 && (((ut8)s[n] & 0xc0) == 0x80)) {
		n--;
	}
	return n;
}

static const char *rpc_extract_cmd_param(RZ_NULLABLE const RzJson *params, RZ_OUT ut64 *max_bytes_out) {
	*max_bytes_out = 0;
	if (!params) {
		return NULL;
	}
	if (params->type == RZ_JSON_STRING) {
		return params->str_value;
	}
	if (params->type == RZ_JSON_OBJECT) {
		const RzJson *cmd_node = rz_json_get(params, "cmd");
		if (!cmd_node || cmd_node->type != RZ_JSON_STRING) {
			return NULL;
		}
		const RzJson *mb_node = rz_json_get(params, "max_bytes");
		if (mb_node && mb_node->type == RZ_JSON_INTEGER && mb_node->num.s_value > 0) {
			*max_bytes_out = (ut64)mb_node->num.s_value;
		}
		return cmd_node->str_value;
	}
	return NULL;
}

/**
 * \brief Dispatch a single JSON-RPC 2.0 request against \p core.
 *
 * Supported methods:
 * - `ping` / `rizin.ping`: returns `{pong: true, version: "..."}`
 * - `cmd` / `rizin.cmd`: executes command string (`params` as string or `{cmd, max_bytes}`),
 *   returns `{output, status, truncated, offset}`
 * - `cmdj` / `rizin.cmdj`: executes command string and embeds parsed JSON in `data` when valid
 * - `quit` / `shutdown`: sets `*should_exit = true` and returns `{ok: true}`
 *
 * \param core The RzCore instance.
 * \param request_json Raw JSON-RPC 2.0 request text.
 * \param should_exit Optional output flag set to true on `quit`/`shutdown`.
 * \return Owned JSON-RPC 2.0 response string, or NULL for notifications (no `id` field) or OOM.
 */
RZ_API RZ_OWN char *rz_core_rpc_dispatch(RZ_NONNULL RzCore *core, RZ_NONNULL const char *request_json, RZ_NULLABLE RZ_OUT bool *should_exit) {
	rz_return_val_if_fail(core && request_json, NULL);
	if (should_exit) {
		*should_exit = false;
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
		ut64 max_bytes = 0;
		const char *cmd = rpc_extract_cmd_param(params, &max_bytes);
		if (!cmd) {
			resp = is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_PARAMS, "Expected string or {cmd} params");
		} else {
			RzCmdStatus cmd_status = RZ_CMD_STATUS_OK;
			char *out = rz_core_cmd_str_status(core, cmd, &cmd_status);
			const char *text = out ? out : "";
			bool truncated = false;
			char *trimmed_copy = NULL;
			if (max_bytes > 0 && strlen(text) > max_bytes) {
				size_t keep = rpc_utf8_prefix_len(text, (size_t)max_bytes);
				trimmed_copy = rz_str_ndup(text, keep);
				if (trimmed_copy) {
					text = trimmed_copy;
					truncated = true;
				}
			}

			if (!is_notification) {
				PJ *pj = pj_new();
				if (pj) {
					pj_o(pj);
					pj_ks(pj, "jsonrpc", "2.0");
					rpc_write_id(pj, id_node);
					pj_ko(pj, "result");
					pj_ki(pj, "status", (int)cmd_status);
					pj_ks(pj, "status_str", rz_cmd_status_tostring(cmd_status));
					pj_kb(pj, "truncated", truncated);
					pj_kn(pj, "offset", core->offset);
					if (want_json && !truncated) {
						char *jcopy = rz_str_dup(text);
						RzJson *parsed = jcopy ? rz_json_parse(jcopy) : NULL;
						if (parsed) {
							pj_kb(pj, "json_valid", true);
							pj_k(pj, "data");
							rz_json_to_pj(parsed, pj, false);
							rz_json_free(parsed);
						} else {
							pj_kb(pj, "json_valid", false);
							pj_ks(pj, "output", text);
						}
						free(jcopy);
					} else {
						pj_ks(pj, "output", text);
					}
					pj_end(pj);
					pj_end(pj);
					resp = pj_drain(pj);
				}
			}
			free(trimmed_copy);
			free(out);
		}
	} else {
		resp = is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_METHOD_NOT_FOUND, "Method not found");
	}

	rz_json_free(req);
	free(mutable_copy);
	return resp;
}

static RZ_OWN char *rpc_read_line(RZ_NONNULL FILE *in) {
	size_t cap = RPC_LINE_INIT_CAP;
	size_t len = 0;
	char *buf = malloc(cap);
	if (!buf) {
		return NULL;
	}
	int ch;
	while ((ch = fgetc(in)) != EOF) {
		if (len + 2 >= cap) {
			if (cap >= RPC_MAX_FRAME_BYTES) {
				free(buf);
				return NULL;
			}
			size_t next_cap = cap * 2;
			char *grown = realloc(buf, next_cap);
			if (!grown) {
				free(buf);
				return NULL;
			}
			buf = grown;
			cap = next_cap;
		}
		buf[len++] = (char)ch;
		if (ch == '\n') {
			break;
		}
	}
	if (len == 0 && ch == EOF) {
		free(buf);
		return NULL;
	}
	buf[len] = '\0';
	return buf;
}

static RZ_OWN char *rpc_read_message(RZ_NONNULL FILE *in, RZ_NONNULL RZ_OUT bool *framed_out) {
	*framed_out = false;
	for (;;) {
		char *line = rpc_read_line(in);
		if (!line) {
			return NULL;
		}
		// Trim leading whitespace
		const char *p = line;
		while (*p && isspace((unsigned char)*p)) {
			p++;
		}
		if (*p == '\0') {
			free(line);
			continue;
		}
		if (!rz_str_ncasecmp(p, "Content-Length:", 15)) {
			*framed_out = true;
			ut64 content_len = strtoull(p + 15, NULL, 10);
			free(line);
			// Consume remaining headers until blank line
			for (;;) {
				char *hdr = rpc_read_line(in);
				if (!hdr) {
					return NULL;
				}
				bool is_blank = (hdr[0] == '\n' || (hdr[0] == '\r' && hdr[1] == '\n'));
				free(hdr);
				if (is_blank) {
					break;
				}
			}
			if (content_len == 0 || content_len > RPC_MAX_FRAME_BYTES) {
				return NULL;
			}
			char *payload = malloc((size_t)content_len + 1);
			if (!payload) {
				return NULL;
			}
			if (fread(payload, 1, (size_t)content_len, in) != (size_t)content_len) {
				free(payload);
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
 * LSP-style framed messages, replying in the matching framing format.
 *
 * \param core The RzCore instance.
 * \param in Input stream (e.g. `stdin`).
 * \param out Output stream (e.g. `stdout`).
 * \return 0 on clean exit / EOF, non-zero on error.
 */
RZ_API int rz_core_rpc_loop(RZ_NONNULL RzCore *core, RZ_NONNULL FILE *in, RZ_NONNULL FILE *out) {
	rz_return_val_if_fail(core && in && out, 1);

	for (;;) {
		bool framed = false;
		char *req = rpc_read_message(in, &framed);
		if (!req) {
			break;
		}
		bool should_exit = false;
		char *resp = rz_core_rpc_dispatch(core, req, &should_exit);
		free(req);
		if (resp) {
			if (framed) {
				size_t rlen = strlen(resp);
				fprintf(out, "Content-Length: %zu\r\n\r\n%s", rlen, resp);
			} else {
				fprintf(out, "%s\n", resp);
			}
			fflush(out);
			free(resp);
		}
		if (should_exit) {
			break;
		}
	}
	return 0;
}
