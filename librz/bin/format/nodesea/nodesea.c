// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file nodesea.c
 * \brief Parser and extractor for Node.js Single Executable Application (SEA) blobs.
 */

#include "nodesea.h"

#define NODESEA_SENTINEL       "NODE_SEA_BLOB"
#define NODESEA_SENTINEL_LEN   13U
#define NODESEA_SCAN_OVERLAP   16U
#define NODESEA_MAX_SCAN_CHUNK (1024U * 1024U)
#define NODESEA_MAX_SCAN_BYTES (16U * 1024U * 1024U)
#define NODESEA_MAX_PATH_LEN   1024U
#define NODESEA_MAX_CODE_LEN   (64U * 1024U * 1024U)

RZ_IPI void rz_bin_nodesea_free(RZ_NULLABLE NodeSeaBlob *blob) {
	if (!blob) {
		return;
	}
	free(blob->code_path);
	free(blob);
}

static bool nodesea_has_js_ext(const char *path) {
	return path && (rz_str_endswith(path, ".js") || rz_str_endswith(path, ".mjs") || rz_str_endswith(path, ".cjs"));
}

static bool nodesea_validate_at(RzBuffer *buf, ut64 off, ut64 file_sz, NodeSeaBlob *out) {
	if (file_sz == UT64_MAX || off > file_sz || file_sz - off < 24) {
		return false;
	}
	ut8 hdr[16];
	if (rz_buf_read_at(buf, off, hdr, sizeof(hdr)) != (st64)sizeof(hdr)) {
		return false;
	}
	ut32 magic = rz_read_le32(hdr);
	if (magic != NODE_SEA_MAGIC) {
		return false;
	}
	ut32 flags = rz_read_le32(hdr + 4);
	ut64 path_len = rz_read_le64(hdr + 8);
	if (path_len == 0 || path_len > NODESEA_MAX_PATH_LEN || path_len > file_sz - off - 24) {
		return false;
	}
	char *path = malloc((size_t)path_len + 1);
	if (!path) {
		return false;
	}
	if (rz_buf_read_at(buf, off + 16, (ut8 *)path, path_len) != (st64)path_len) {
		free(path);
		return false;
	}
	path[path_len] = '\0';
	for (size_t i = 0; i < (size_t)path_len; i++) {
		ut8 c = (ut8)path[i];
		if (c < 0x20 || c > 0x7e) {
			free(path);
			return false;
		}
	}
	ut64 code_len = 0;
	if (!rz_buf_read_le64_at(buf, off + 16 + path_len, &code_len) ||
		code_len == 0 || code_len > NODESEA_MAX_CODE_LEN ||
		code_len > file_sz - off - 24 - path_len) {
		free(path);
		return false;
	}
	if (out) {
		out->blob_offset = off;
		out->flags = flags;
		out->code_offset = off + 24 + path_len;
		out->code_size = code_len;
		out->code_path = path;
	} else {
		free(path);
	}
	return true;
}

static bool nodesea_find_blob(RzBuffer *buf, NodeSeaBlob *out) {
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || file_sz < 32) {
		return false;
	}
	ut8 magic_le[4];
	rz_write_le32(magic_le, NODE_SEA_MAGIC);

	ut64 scan_limit = RZ_MIN(file_sz, (ut64)NODESEA_MAX_SCAN_BYTES);
	size_t chunk_sz = (size_t)RZ_MIN(scan_limit, (ut64)NODESEA_MAX_SCAN_CHUNK);
	ut8 *chunk = malloc(chunk_sz);
	if (!chunk) {
		return false;
	}
	bool has_sentinel = false;
	bool has_fallback = false;
	bool found = false;
	NodeSeaBlob fallback = { 0 };
	NodeSeaBlob match = { 0 };
	ut64 off = 0;
	while (off < scan_limit) {
		ut64 to_read = RZ_MIN((ut64)chunk_sz, scan_limit - off);
		st64 rd = rz_buf_read_at(buf, off, chunk, to_read);
		if (rd < 4) {
			break;
		}
		if (!has_sentinel && rz_mem_mem(chunk, (size_t)rd, (const ut8 *)NODESEA_SENTINEL, NODESEA_SENTINEL_LEN)) {
			has_sentinel = true;
		}
		size_t pos = 0;
		while (pos + 4 <= (size_t)rd) {
			const ut8 *hit = rz_mem_mem(chunk + pos, (size_t)rd - pos, magic_le, 4);
			if (!hit) {
				break;
			}
			size_t rel = (size_t)(hit - chunk);
			NodeSeaBlob cand = { 0 };
			if (nodesea_validate_at(buf, off + (ut64)rel, file_sz, &cand)) {
				if (nodesea_has_js_ext(cand.code_path)) {
					match = cand;
					found = true;
					break;
				}
				if (!has_fallback) {
					fallback = cand;
					has_fallback = true;
				} else {
					free(cand.code_path);
				}
			}
			pos = rel + 4;
		}
		if (found || off + (ut64)rd >= scan_limit || (ut64)rd <= NODESEA_SCAN_OVERLAP) {
			break;
		}
		off += (ut64)rd - NODESEA_SCAN_OVERLAP;
	}
	free(chunk);
	if (found) {
		free(fallback.code_path);
		if (out) {
			*out = match;
		} else {
			free(match.code_path);
		}
		return true;
	}
	// Require sentinel when the candidate path does not use a .js/.mjs/.cjs extension
	if (has_fallback && has_sentinel) {
		if (out) {
			*out = fallback;
		} else {
			free(fallback.code_path);
		}
		return true;
	}
	free(fallback.code_path);
	return false;
}

RZ_IPI bool rz_bin_nodesea_check_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, false);
	NodeSeaBlob tmp = { 0 };
	bool ok = nodesea_find_blob(buf, &tmp);
	free(tmp.code_path);
	return ok;
}

RZ_IPI RZ_OWN NodeSeaBlob *rz_bin_nodesea_new_from_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, NULL);
	NodeSeaBlob *blob = RZ_NEW0(NodeSeaBlob);
	if (!blob) {
		return NULL;
	}
	if (!nodesea_find_blob(buf, blob)) {
		rz_bin_nodesea_free(blob);
		return NULL;
	}
	return blob;
}

RZ_IPI RZ_OWN RzBuffer *rz_bin_nodesea_extract_code(RZ_NONNULL RzBuffer *buf, RZ_NONNULL const NodeSeaBlob *blob) {
	rz_return_val_if_fail(buf && blob, NULL);
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || blob->code_offset > file_sz || blob->code_size > file_sz - blob->code_offset) {
		return NULL;
	}
	return rz_buf_new_slice(buf, blob->code_offset, blob->code_size);
}
