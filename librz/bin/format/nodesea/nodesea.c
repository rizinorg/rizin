// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file nodesea.c
 * \brief Parser and extractor for Node.js Single Executable Application (SEA) blobs.
 */

#include "nodesea.h"

#define NODESEA_SENTINEL_LEN   13U
#define NODESEA_SENTINEL_MASK  0x5aU
#define NODESEA_SCAN_OVERLAP   16U
#define NODESEA_MAX_SCAN_CHUNK (1024U * 1024U)
#define NODESEA_MAX_SCAN_BYTES (16U * 1024U * 1024U)
#define NODESEA_MAX_PATH_LEN   1024U
#define NODESEA_MAX_CODE_LEN   (64U * 1024U * 1024U)
#define NODESEA_MAX_SECTS      256U

// XOR-masked so the literal sentinel is not embedded verbatim in .rodata.
static const ut8 NODESEA_SENTINEL_MASKED[NODESEA_SENTINEL_LEN] = {
	'N' ^ NODESEA_SENTINEL_MASK, 'O' ^ NODESEA_SENTINEL_MASK,
	'D' ^ NODESEA_SENTINEL_MASK, 'E' ^ NODESEA_SENTINEL_MASK,
	'_' ^ NODESEA_SENTINEL_MASK, 'S' ^ NODESEA_SENTINEL_MASK,
	'E' ^ NODESEA_SENTINEL_MASK, 'A' ^ NODESEA_SENTINEL_MASK,
	'_' ^ NODESEA_SENTINEL_MASK, 'B' ^ NODESEA_SENTINEL_MASK,
	'L' ^ NODESEA_SENTINEL_MASK, 'O' ^ NODESEA_SENTINEL_MASK,
	'B' ^ NODESEA_SENTINEL_MASK
};

static void nodesea_decode_sentinel(ut8 out[NODESEA_SENTINEL_LEN]) {
	volatile ut8 mask = NODESEA_SENTINEL_MASK;
	for (size_t i = 0; i < NODESEA_SENTINEL_LEN; i++) {
		out[i] = NODESEA_SENTINEL_MASKED[i] ^ mask;
	}
}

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

static bool nodesea_scan_range(RzBuffer *buf, ut64 file_sz, ut64 range_start, ut64 range_end,
	const ut8 sentinel[NODESEA_SENTINEL_LEN], const ut8 magic_le[4], RZ_NULLABLE NodeSeaBlob *out) {
	if (range_start >= range_end || range_end > file_sz || range_end - range_start < 24) {
		return false;
	}
	ut64 span = range_end - range_start;
	size_t chunk_sz = (size_t)RZ_MIN(span, (ut64)NODESEA_MAX_SCAN_CHUNK);
	ut8 *chunk = malloc(chunk_sz);
	if (!chunk) {
		return false;
	}
	bool has_sentinel = false;
	bool has_fallback = false;
	bool found = false;
	NodeSeaBlob fallback = { 0 };
	NodeSeaBlob match = { 0 };
	ut64 off = range_start;
	while (off < range_end) {
		ut64 to_read = RZ_MIN((ut64)chunk_sz, range_end - off);
		st64 rd = rz_buf_read_at(buf, off, chunk, to_read);
		if (rd < 4) {
			break;
		}
		if (!has_sentinel && rz_mem_mem(chunk, (size_t)rd, sentinel, NODESEA_SENTINEL_LEN)) {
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
		if (found || off + (ut64)rd >= range_end || (ut64)rd <= NODESEA_SCAN_OVERLAP) {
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

static bool nodesea_try_pe(RzBuffer *buf, ut64 file_sz,
	const ut8 sentinel[NODESEA_SENTINEL_LEN], const ut8 magic_le[4],
	RZ_NULLABLE NodeSeaBlob *out, bool *is_pe_out) {
	*is_pe_out = false;
	if (file_sz < 0x40) {
		return false;
	}
	ut32 e_lfanew = 0;
	if (!rz_buf_read_le32_at(buf, 0x3c, &e_lfanew) || e_lfanew < 4 ||
		(ut64)e_lfanew > file_sz - 24) {
		return false;
	}
	ut8 pe_hdr[24];
	if (rz_buf_read_at(buf, e_lfanew, pe_hdr, sizeof(pe_hdr)) != (st64)sizeof(pe_hdr) ||
		memcmp(pe_hdr, "PE\0\0", 4) != 0) {
		return false;
	}
	ut16 nsects = rz_read_le16(pe_hdr + 6);
	ut16 opt_sz = rz_read_le16(pe_hdr + 20);
	ut64 sec_off = (ut64)e_lfanew + 24 + opt_sz;
	if (nsects == 0 || nsects > NODESEA_MAX_SECTS ||
		sec_off > file_sz || (ut64)nsects * 40 > file_sz - sec_off) {
		return false;
	}
	*is_pe_out = true;
	for (ut16 i = 0; i < nsects; i++) {
		ut8 sh[40];
		if (rz_buf_read_at(buf, sec_off + (ut64)i * 40, sh, sizeof(sh)) != (st64)sizeof(sh)) {
			break;
		}
		if (memcmp(sh, ".rsrc\0\0\0", 8) != 0) {
			continue;
		}
		ut32 raw_sz = rz_read_le32(sh + 16);
		ut32 raw_ptr = rz_read_le32(sh + 20);
		if (raw_sz >= 24 && raw_ptr < file_sz) {
			ut64 end = raw_ptr + RZ_MIN((ut64)raw_sz, RZ_MIN(file_sz - raw_ptr, (ut64)NODESEA_MAX_SCAN_BYTES));
			if (nodesea_scan_range(buf, file_sz, raw_ptr, end, sentinel, magic_le, out)) {
				return true;
			}
		}
	}
	return false;
}

static bool nodesea_try_elf(RzBuffer *buf, ut64 file_sz,
	const ut8 sentinel[NODESEA_SENTINEL_LEN], const ut8 magic_le[4],
	RZ_NULLABLE NodeSeaBlob *out, bool *is_elf_with_shdrs) {
	*is_elf_with_shdrs = false;
	if (file_sz < 64) {
		return false;
	}
	ut8 ehdr[64];
	if (rz_buf_read_at(buf, 0, ehdr, sizeof(ehdr)) != (st64)sizeof(ehdr)) {
		return false;
	}
	bool is64 = ehdr[4] == 2;
	bool be = ehdr[5] == 2;
	ut64 shoff = is64
		? (be ? rz_read_be64(ehdr + 40) : rz_read_le64(ehdr + 40))
		: (be ? rz_read_be32(ehdr + 32) : rz_read_le32(ehdr + 32));
	ut16 shentsize = is64
		? (be ? rz_read_be16(ehdr + 58) : rz_read_le16(ehdr + 58))
		: (be ? rz_read_be16(ehdr + 46) : rz_read_le16(ehdr + 46));
	ut16 shnum = is64
		? (be ? rz_read_be16(ehdr + 60) : rz_read_le16(ehdr + 60))
		: (be ? rz_read_be16(ehdr + 48) : rz_read_le16(ehdr + 48));
	size_t min_entsz = is64 ? 64 : 40;
	if (shoff == 0 || shnum == 0 || shnum > NODESEA_MAX_SECTS || shentsize < min_entsz ||
		shoff > file_sz || (ut64)shnum * shentsize > file_sz - shoff) {
		return false;
	}
	*is_elf_with_shdrs = true;
	ut64 scanned = 0;
	for (ut16 i = 0; i < shnum && scanned < NODESEA_MAX_SCAN_BYTES; i++) {
		ut8 sh[64];
		if (rz_buf_read_at(buf, shoff + (ut64)i * shentsize, sh, min_entsz) != (st64)min_entsz) {
			break;
		}
		ut32 sh_type = be ? rz_read_be32(sh + 4) : rz_read_le32(sh + 4);
		// SHT_NOTE == 7 (postject injects NODE_SEA_BLOB in .note.node.sea)
		if (sh_type != 7) {
			continue;
		}
		ut64 s_off = is64
			? (be ? rz_read_be64(sh + 24) : rz_read_le64(sh + 24))
			: (be ? rz_read_be32(sh + 16) : rz_read_le32(sh + 16));
		ut64 s_sz = is64
			? (be ? rz_read_be64(sh + 32) : rz_read_le64(sh + 32))
			: (be ? rz_read_be32(sh + 20) : rz_read_le32(sh + 20));
		if (s_sz < 24 || s_off >= file_sz) {
			continue;
		}
		ut64 budget = NODESEA_MAX_SCAN_BYTES - scanned;
		ut64 take = RZ_MIN(s_sz, RZ_MIN(file_sz - s_off, budget));
		scanned += take;
		if (nodesea_scan_range(buf, file_sz, s_off, s_off + take, sentinel, magic_le, out)) {
			return true;
		}
	}
	return false;
}

static bool nodesea_try_macho(RzBuffer *buf, ut64 file_sz, ut32 magic_be,
	const ut8 sentinel[NODESEA_SENTINEL_LEN], const ut8 magic_le[4],
	RZ_NULLABLE NodeSeaBlob *out, bool *is_macho_out) {
	*is_macho_out = false;
	bool is64 = (magic_be == 0xcffaedfeU || magic_be == 0xfeedfacfU);
	bool be = (magic_be == 0xfeedfaceU || magic_be == 0xfeedfacfU);
	ut64 hdr_sz = is64 ? 32 : 28;
	if (file_sz < hdr_sz) {
		return false;
	}
	ut8 hdr[32];
	if (rz_buf_read_at(buf, 0, hdr, hdr_sz) != (st64)hdr_sz) {
		return false;
	}
	ut32 ncmds = be ? rz_read_be32(hdr + 16) : rz_read_le32(hdr + 16);
	ut32 sizeofcmds = be ? rz_read_be32(hdr + 20) : rz_read_le32(hdr + 20);
	if (ncmds > NODESEA_MAX_SECTS || sizeofcmds > file_sz - hdr_sz) {
		return false;
	}
	*is_macho_out = true;
	ut64 cur = hdr_sz;
	ut64 cmds_end = hdr_sz + sizeofcmds;
	for (ut32 i = 0; i < ncmds && cur + 8 <= cmds_end; i++) {
		ut8 lc[8];
		if (rz_buf_read_at(buf, cur, lc, sizeof(lc)) != (st64)sizeof(lc)) {
			break;
		}
		ut32 cmd = be ? rz_read_be32(lc) : rz_read_le32(lc);
		ut32 cmdsize = be ? rz_read_be32(lc + 4) : rz_read_le32(lc + 4);
		if (cmdsize < 8 || cmdsize > cmds_end - cur) {
			break;
		}
		// LC_SEGMENT (0x1) or LC_SEGMENT_64 (0x19)
		if ((cmd == 0x19U && cmdsize >= 72) || (cmd == 0x1U && cmdsize >= 56)) {
			ut8 seg[72];
			size_t need = cmd == 0x19U ? 72 : 56;
			if (rz_buf_read_at(buf, cur, seg, need) == (st64)need &&
				!memcmp(seg + 8, "NODE_SEA", 8)) {
				ut64 foff = cmd == 0x19U
					? (be ? rz_read_be64(seg + 40) : rz_read_le64(seg + 40))
					: (be ? rz_read_be32(seg + 32) : rz_read_le32(seg + 32));
				ut64 fsz = cmd == 0x19U
					? (be ? rz_read_be64(seg + 48) : rz_read_le64(seg + 48))
					: (be ? rz_read_be32(seg + 36) : rz_read_le32(seg + 36));
				if (fsz >= 24 && foff < file_sz) {
					ut64 end = foff + RZ_MIN(fsz, RZ_MIN(file_sz - foff, (ut64)NODESEA_MAX_SCAN_BYTES));
					if (nodesea_scan_range(buf, file_sz, foff, end, sentinel, magic_le, out)) {
						return true;
					}
				}
			}
		}
		cur += cmdsize;
	}
	return false;
}

static bool nodesea_find_blob(RzBuffer *buf, RZ_NULLABLE NodeSeaBlob *out) {
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || file_sz < 32) {
		return false;
	}
	ut8 sentinel[NODESEA_SENTINEL_LEN];
	nodesea_decode_sentinel(sentinel);
	ut8 magic_le[4];
	rz_write_le32(magic_le, NODE_SEA_MAGIC);

	ut8 hdr4[4];
	if (rz_buf_read_at(buf, 0, hdr4, sizeof(hdr4)) == (st64)sizeof(hdr4)) {
		ut32 magic_be = rz_read_be32(hdr4);
		if (hdr4[0] == 'M' && hdr4[1] == 'Z') {
			bool is_pe = false;
			bool ok = nodesea_try_pe(buf, file_sz, sentinel, magic_le, out, &is_pe);
			if (is_pe) {
				return ok;
			}
		} else if (magic_be == 0x7f454c46U) {
			bool has_shdrs = false;
			bool ok = nodesea_try_elf(buf, file_sz, sentinel, magic_le, out, &has_shdrs);
			if (has_shdrs) {
				return ok;
			}
		} else if (magic_be == 0xfeedfaceU || magic_be == 0xcefaedfeU ||
			magic_be == 0xfeedfacfU || magic_be == 0xcffaedfeU) {
			bool is_macho = false;
			bool ok = nodesea_try_macho(buf, file_sz, magic_be, sentinel, magic_le, out, &is_macho);
			if (is_macho) {
				return ok;
			}
		}
	}

	ut64 scan_limit = RZ_MIN(file_sz, (ut64)NODESEA_MAX_SCAN_BYTES);
	return nodesea_scan_range(buf, file_sz, 0, scan_limit, sentinel, magic_le, out);
}

RZ_IPI bool rz_bin_nodesea_check_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, false);
	return nodesea_find_blob(buf, NULL);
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
