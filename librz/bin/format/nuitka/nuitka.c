// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file nuitka.c
 * \brief Parser and extractor for Nuitka onefile containers ("KAY" + zstd or "KAX" raw).
 */

#include "nuitka.h"
#include <rz_hash.h>
#include <zstd.h>

static const ut8 NUITKA_KAY_ZSTD[7] = { 'K', 'A', 'Y', 0x28, 0xb5, 0x2f, 0xfd };
static const ut8 NUITKA_KAX[3] = { 'K', 'A', 'X' };

#define NUITKA_SCAN_CHUNK       (4 * 1024 * 1024)
#define NUITKA_MAX_STREAM_BYTES (256 * 1024 * 1024)
#define NUITKA_PROBE_BYTES      4096U
#define NUITKA_MAX_ENTRIES      8192U
#define NUITKA_MAX_PATH_CHARS   1024U
#define NUITKA_MIN_STREAM_BYTES 10U
#define NUITKA_MIN_FILE_BYTES   (3U + NUITKA_MIN_STREAM_BYTES)

static void nuitka_entry_free(NuitkaEntry *e) {
	if (!e) {
		return;
	}
	free(e->name);
	free(e);
}

RZ_IPI void rz_bin_nuitka_free(RZ_NULLABLE NuitkaArchive *arch) {
	if (!arch) {
		return;
	}
	rz_pvector_free(arch->entries);
	rz_buf_free(arch->stream_buf);
	free(arch);
}

static bool nuitka_append_bytes(ut8 **buf_io, size_t *cap_io, size_t *len_io, const ut8 *src, size_t n, size_t max_bytes) {
	if (n == 0) {
		return true;
	}
	if (n > max_bytes || *len_io > max_bytes - n) {
		return false;
	}
	size_t need = *len_io + n;
	if (need > *cap_io) {
		size_t new_cap = *cap_io ? *cap_io : RZ_MIN((size_t)NUITKA_PROBE_BYTES, max_bytes);
		while (new_cap < need) {
			if (new_cap > max_bytes / 2) {
				new_cap = max_bytes;
				break;
			}
			new_cap *= 2;
		}
		ut8 *tmp = realloc(*buf_io, new_cap);
		if (!tmp) {
			return false;
		}
		*buf_io = tmp;
		*cap_io = new_cap;
	}
	memcpy(*buf_io + *len_io, src, n);
	*len_io = need;
	return true;
}

static bool nuitka_check_zstd_header(RzBuffer *buf, ut64 file_sz, ut64 zstd_off, unsigned long long *fcs_out) {
	if (zstd_off >= file_sz || file_sz - zstd_off < 6) {
		return false;
	}
	ut8 zhdr[32];
	st64 zrd = rz_buf_read_at(buf, zstd_off, zhdr, RZ_MIN((ut64)sizeof(zhdr), file_sz - zstd_off));
	if (zrd < 6) {
		return false;
	}
	unsigned long long fcs = ZSTD_getFrameContentSize(zhdr, (size_t)zrd);
	if (fcs == ZSTD_CONTENTSIZE_ERROR) {
		return false;
	}
	if (fcs != ZSTD_CONTENTSIZE_UNKNOWN &&
		(fcs < NUITKA_MIN_STREAM_BYTES || fcs > NUITKA_MAX_STREAM_BYTES)) {
		return false;
	}
	if (fcs_out) {
		*fcs_out = fcs;
	}
	return true;
}

static RzBuffer *nuitka_decompress_zstd(RzBuffer *buf, ut64 zstd_off, size_t max_bytes, bool allow_partial, bool *complete_out) {
	if (complete_out) {
		*complete_out = false;
	}
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || zstd_off >= file_sz || max_bytes == 0) {
		return NULL;
	}
	ZSTD_DStream *dstream = ZSTD_createDStream();
	if (!dstream) {
		return NULL;
	}
	size_t init_res = ZSTD_initDStream(dstream);
	if (ZSTD_isError(init_res)) {
		ZSTD_freeDStream(dstream);
		return NULL;
	}

	const size_t in_cap = ZSTD_DStreamInSize();
	const size_t out_cap = RZ_MIN(ZSTD_DStreamOutSize(), max_bytes);
	ut8 *in_buf = malloc(in_cap);
	ut8 *out_buf = malloc(out_cap);
	if (!in_buf || !out_buf) {
		free(in_buf);
		free(out_buf);
		ZSTD_freeDStream(dstream);
		return NULL;
	}

	ut8 *accum = NULL;
	size_t accum_cap = 0;
	size_t accum_len = 0;
	ut64 pos = zstd_off;
	bool done = false;
	bool err = false;

	while (pos < file_sz && !done && !err && accum_len < max_bytes) {
		ut64 to_read = RZ_MIN((ut64)in_cap, file_sz - pos);
		st64 rd = rz_buf_read_at(buf, pos, in_buf, to_read);
		if (rd <= 0) {
			err = true;
			break;
		}
		pos += (ut64)rd;
		ZSTD_inBuffer input = { in_buf, (size_t)rd, 0 };
		bool output_full = false;
		do {
			ZSTD_outBuffer output = { out_buf, out_cap, 0 };
			size_t ret = ZSTD_decompressStream(dstream, &output, &input);
			if (ZSTD_isError(ret)) {
				err = true;
				break;
			}
			if (output.pos > 0) {
				size_t keep = RZ_MIN(output.pos, max_bytes - accum_len);
				if (!nuitka_append_bytes(&accum, &accum_cap, &accum_len, out_buf, keep, max_bytes)) {
					err = true;
					break;
				}
			}
			if (ret == 0) {
				done = true;
				break;
			}
			output_full = (output.pos == output.size);
		} while ((input.pos < input.size || output_full) && accum_len < max_bytes);
	}

	free(in_buf);
	free(out_buf);
	ZSTD_freeDStream(dstream);

	if (err || accum_len == 0 || (!done && !allow_partial)) {
		free(accum);
		return NULL;
	}
	if (complete_out) {
		*complete_out = done;
	}
	RzBuffer *res = rz_buf_new_with_pointers(accum, (ut64)accum_len, true);
	if (!res) {
		free(accum);
		return NULL;
	}
	return res;
}

static bool nuitka_is_valid_utf8(const ut8 *data, size_t len) {
	size_t i = 0;
	while (i < len) {
		RzCodePoint cp = 0;
		size_t step = rz_utf8_decode(data + i, len - i, &cp, false);
		if (step == 0) {
			return false;
		}
		i += step;
	}
	return true;
}

static char *nuitka_read_path(RzBuffer *sbuf, ut64 *pos_io, ut64 ssz, bool is_utf16, bool *at_eof) {
	ut64 pos = *pos_io;
	*at_eof = false;
	if (is_utf16) {
		if (pos == ssz) {
			*at_eof = true;
			return NULL;
		}
		if (pos + 2 > ssz) {
			return NULL;
		}
		ut16 first = 0;
		if (!rz_buf_read_le16_at(sbuf, pos, &first)) {
			return NULL;
		}
		if (first == 0) {
			*at_eof = true;
			return NULL;
		}
		char tmp[NUITKA_MAX_PATH_CHARS + 1];
		size_t n = 0;
		while (pos + 2 <= ssz) {
			ut16 ch = 0;
			if (!rz_buf_read_le16_at(sbuf, pos, &ch)) {
				return NULL;
			}
			pos += 2;
			if (ch == 0) {
				tmp[n] = '\0';
				*pos_io = pos;
				return rz_str_dup(tmp);
			}
			if (n >= NUITKA_MAX_PATH_CHARS || ch < 0x20 || ch == 0x7f) {
				return NULL;
			}
			if (ch > 0x7e) {
				tmp[n++] = '?';
			} else {
				tmp[n++] = (char)ch;
			}
		}
		return NULL;
	}

	if (pos >= ssz) {
		*at_eof = true;
		return NULL;
	}
	ut8 first = 0;
	if (!rz_buf_read8_at(sbuf, pos, &first)) {
		return NULL;
	}
	if (first == 0) {
		*at_eof = true;
		return NULL;
	}
	char tmp[NUITKA_MAX_PATH_CHARS + 1];
	size_t n = 0;
	while (pos < ssz) {
		ut8 ch = 0;
		if (!rz_buf_read8_at(sbuf, pos, &ch)) {
			return NULL;
		}
		pos++;
		if (ch == 0) {
			if (!nuitka_is_valid_utf8((const ut8 *)tmp, n)) {
				return NULL;
			}
			tmp[n] = '\0';
			*pos_io = pos;
			return rz_str_dup(tmp);
		}
		if (n >= NUITKA_MAX_PATH_CHARS || ch < 0x20 || ch == 0x7f) {
			return NULL;
		}
		tmp[n++] = (char)ch;
	}
	return NULL;
}

static bool nuitka_looks_like_path_start(RzBuffer *sbuf, ut64 pos, ut64 ssz, bool is_utf16) {
	if (is_utf16) {
		if (pos + 2 > ssz) {
			return false;
		}
		ut16 ch = 0;
		if (!rz_buf_read_le16_at(sbuf, pos, &ch)) {
			return false;
		}
		return ch == 0 || (ch >= 0x20 && ch < 0x7f);
	}
	if (pos >= ssz) {
		return false;
	}
	ut8 ch = 0;
	if (!rz_buf_read8_at(sbuf, pos, &ch)) {
		return false;
	}
	return ch == 0 || (ch >= 0x20 && ch < 0x7f) || (ch >= 0xc2 && ch <= 0xf4);
}

static ut64 nuitka_buf_fwd_hash(const ut8 *buf, ut64 size, void *user) {
	return rz_hash_cfg_update((RzHashCfg *)user, buf, size) ? size : 0;
}

static bool nuitka_verify_crc32(RzBuffer *sbuf, ut64 offset, ut64 size, ut32 expected) {
	ut64 ssz = rz_buf_size(sbuf);
	if (ssz == UT64_MAX || offset > ssz || size > ssz - offset) {
		return false;
	}
	RzHash *rh = rz_hash_new();
	if (!rh) {
		return false;
	}
	RzHashCfg *md = rz_hash_cfg_new_with_algo(rh, "crc32", NULL, 0);
	if (!md) {
		rz_hash_free(rh);
		return false;
	}
	bool ok = true;
	if (size > 0) {
		ok = rz_buf_fwd_scan(sbuf, offset, size, nuitka_buf_fwd_hash, md) == size;
	}
	if (ok) {
		RzHashSize dsz = 0;
		const ut8 *digest = NULL;
		ok = rz_hash_cfg_final(md) &&
			(digest = rz_hash_cfg_get_result(md, "crc32", &dsz)) &&
			dsz == 4 &&
			rz_read_be32(digest) == expected;
	}
	rz_hash_cfg_free(md);
	rz_hash_free(rh);
	return ok;
}

static bool nuitka_probe_may_be_utf16(const ut8 probe[4]) {
	if (probe[0] < 0x20 || probe[0] >= 0x7f || probe[1] != 0x00) {
		return false;
	}
	return (probe[2] >= 0x20 && probe[2] < 0x7f && probe[3] == 0x00) ||
		(probe[2] == 0x00 && probe[3] == 0x00);
}

static NuitkaArchive *nuitka_parse_stream_encoding(RzBuffer *sbuf, ut64 hdr_off, bool is_comp, bool is_utf16) {
	ut64 ssz = rz_buf_size(sbuf);
	if (ssz == UT64_MAX || ssz < NUITKA_MIN_STREAM_BYTES) {
		return NULL;
	}
	NuitkaArchive *arch = RZ_NEW0(NuitkaArchive);
	if (!arch) {
		return NULL;
	}
	arch->header_offset = hdr_off;
	arch->is_compressed = is_comp;
	arch->is_utf16 = is_utf16;
	arch->stream_buf = rz_buf_ref(sbuf);
	arch->entries = rz_pvector_new((RzPVectorFree)nuitka_entry_free);
	if (!arch->entries) {
		rz_bin_nuitka_free(arch);
		return NULL;
	}

	// Detect whether entries carry a 4-byte CRC32 field after the 8-byte size (Nuitka 1.x/2.x)
	int has_crc = -1;
	ut64 pos = 0;
	bool valid_eof = false;
	while (pos < ssz && rz_pvector_len(arch->entries) < NUITKA_MAX_ENTRIES) {
		bool at_eof = false;
		char *name = nuitka_read_path(sbuf, &pos, ssz, is_utf16, &at_eof);
		if (!name) {
			valid_eof = at_eof;
			break;
		}
		ut64 esz = 0;
		if (pos + 8 > ssz || !rz_buf_read_le64_at(sbuf, pos, &esz)) {
			free(name);
			break;
		}
		pos += 8;

		ut32 crc = 0;
		if (has_crc < 0) {
			// Probe whether pos+4+esz lands cleanly on the next path or EOF
			bool crc_ok = (pos + 4 <= ssz && esz <= ssz - (pos + 4) &&
				(pos + 4 + esz == ssz || nuitka_looks_like_path_start(sbuf, pos + 4 + esz, ssz, is_utf16)));
			bool nocrc_ok = (esz <= ssz - pos &&
				(pos + esz == ssz || nuitka_looks_like_path_start(sbuf, pos + esz, ssz, is_utf16)));
			if (crc_ok && !nocrc_ok) {
				has_crc = 1;
			} else if (nocrc_ok && !crc_ok) {
				has_crc = 0;
			} else if (crc_ok && nocrc_ok) {
				ut32 cand_crc = 0;
				has_crc = (rz_buf_read_le32_at(sbuf, pos, &cand_crc) &&
						  nuitka_verify_crc32(sbuf, pos + 4, esz, cand_crc))
					? 1
					: 0;
			} else {
				free(name);
				break;
			}
		}
		if (has_crc == 1) {
			if (pos + 4 > ssz || !rz_buf_read_le32_at(sbuf, pos, &crc)) {
				free(name);
				break;
			}
			pos += 4;
		}
		if (esz > ssz - pos) {
			free(name);
			break;
		}

		NuitkaEntry *ent = RZ_NEW0(NuitkaEntry);
		if (!ent) {
			free(name);
			break;
		}
		ent->offset = pos;
		ent->size = esz;
		ent->crc32 = crc;
		ent->name = name;
		if (!rz_pvector_push(arch->entries, ent)) {
			nuitka_entry_free(ent);
			break;
		}
		pos += esz;
		if (pos == ssz) {
			valid_eof = true;
			break;
		}
	}

	if (!valid_eof && rz_pvector_len(arch->entries) == NUITKA_MAX_ENTRIES) {
		valid_eof = true;
	}
	if (!valid_eof || rz_pvector_empty(arch->entries)) {
		rz_bin_nuitka_free(arch);
		return NULL;
	}
	return arch;
}

static NuitkaArchive *nuitka_parse_stream(RzBuffer *sbuf, ut64 hdr_off, bool is_comp) {
	ut8 probe[4] = { 0 };
	if (rz_buf_read_at(sbuf, 0, probe, sizeof(probe)) < (st64)sizeof(probe)) {
		return NULL;
	}
	if (nuitka_probe_may_be_utf16(probe)) {
		NuitkaArchive *arch = nuitka_parse_stream_encoding(sbuf, hdr_off, is_comp, true);
		if (arch) {
			return arch;
		}
	}
	return nuitka_parse_stream_encoding(sbuf, hdr_off, is_comp, false);
}

static bool nuitka_probe_stream_header_encoding(RzBuffer *pbuf, ut64 psz, unsigned long long fcs, bool is_utf16) {
	ut64 pos = 0;
	bool at_eof = false;
	char *name = nuitka_read_path(pbuf, &pos, psz, is_utf16, &at_eof);
	if (!name) {
		return false;
	}
	free(name);
	ut64 esz = 0;
	if (pos + 8 > psz || !rz_buf_read_le64_at(pbuf, pos, &esz)) {
		return false;
	}
	pos += 8;
	if (esz > NUITKA_MAX_STREAM_BYTES) {
		return false;
	}
	if (fcs != ZSTD_CONTENTSIZE_UNKNOWN && (pos > fcs || esz > fcs - pos)) {
		return false;
	}
	if (esz < psz - pos) {
		bool nocrc_ok = nuitka_looks_like_path_start(pbuf, pos + esz, psz, is_utf16);
		bool crc_ok = (pos + 4 <= psz && esz >= psz - (pos + 4)) ||
			(pos + 4 < psz && esz < psz - (pos + 4) &&
				nuitka_looks_like_path_start(pbuf, pos + 4 + esz, psz, is_utf16));
		return nocrc_ok || crc_ok;
	}
	return true;
}

static bool nuitka_probe_stream_header(RzBuffer *pbuf, unsigned long long fcs) {
	ut64 psz = rz_buf_size(pbuf);
	if (psz == UT64_MAX || psz < NUITKA_MIN_STREAM_BYTES) {
		return false;
	}
	ut8 probe[4] = { 0 };
	if (rz_buf_read_at(pbuf, 0, probe, sizeof(probe)) < (st64)sizeof(probe)) {
		return false;
	}
	if (nuitka_probe_may_be_utf16(probe) &&
		nuitka_probe_stream_header_encoding(pbuf, psz, fcs, true)) {
		return true;
	}
	return nuitka_probe_stream_header_encoding(pbuf, psz, fcs, false);
}

static NuitkaArchive *nuitka_parse_at(RzBuffer *buf, ut64 file_sz, ut64 hdr_off, bool is_comp) {
	RzBuffer *sbuf = NULL;
	if (is_comp) {
		if (!nuitka_check_zstd_header(buf, file_sz, hdr_off + 3, NULL)) {
			return NULL;
		}
		sbuf = nuitka_decompress_zstd(buf, hdr_off + 3, NUITKA_MAX_STREAM_BYTES, false, NULL);
	} else {
		ut64 raw_sz = RZ_MIN(file_sz - (hdr_off + 3), (ut64)NUITKA_MAX_STREAM_BYTES);
		sbuf = rz_buf_new_slice(buf, hdr_off + 3, raw_sz);
	}
	if (!sbuf) {
		return NULL;
	}
	NuitkaArchive *arch = nuitka_parse_stream(sbuf, hdr_off, is_comp);
	rz_buf_free(sbuf);
	return arch;
}

static bool nuitka_check_at(RzBuffer *buf, ut64 file_sz, ut64 hdr_off, bool is_comp) {
	if (!is_comp) {
		NuitkaArchive *arch = nuitka_parse_at(buf, file_sz, hdr_off, false);
		bool ok = arch != NULL;
		rz_bin_nuitka_free(arch);
		return ok;
	}
	unsigned long long fcs = ZSTD_CONTENTSIZE_UNKNOWN;
	if (!nuitka_check_zstd_header(buf, file_sz, hdr_off + 3, &fcs)) {
		return false;
	}
	bool complete = false;
	RzBuffer *pbuf = nuitka_decompress_zstd(buf, hdr_off + 3, NUITKA_PROBE_BYTES, true, &complete);
	if (!pbuf) {
		return false;
	}
	bool ok = false;
	if (complete) {
		NuitkaArchive *arch = nuitka_parse_stream(pbuf, hdr_off, true);
		ok = arch != NULL;
		rz_bin_nuitka_free(arch);
	} else {
		ok = nuitka_probe_stream_header(pbuf, fcs);
	}
	rz_buf_free(pbuf);
	return ok;
}

static bool nuitka_scan_header(RzBuffer *buf, RZ_NULLABLE NuitkaArchive **arch_out) {
	if (arch_out) {
		*arch_out = NULL;
	}
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || file_sz < NUITKA_MIN_FILE_BYTES) {
		return false;
	}
	const size_t overlap = sizeof(NUITKA_KAY_ZSTD) - 1;
	size_t chunk_cap = (size_t)RZ_MIN((ut64)NUITKA_SCAN_CHUNK, file_sz);
	ut8 *chunk = malloc(chunk_cap);
	if (!chunk) {
		return false;
	}
	ut64 off = 0;
	bool found = false;
	while (off < file_sz) {
		ut64 to_read = RZ_MIN((ut64)chunk_cap, file_sz - off);
		st64 rd = rz_buf_read_at(buf, off, chunk, to_read);
		if (rd < (st64)sizeof(NUITKA_KAX)) {
			break;
		}
		// Check "KAY" + zstd magic or raw "KAX" followed by printable ASCII/UTF-8 or UTF-16LE filename
		size_t pos = 0;
		while (pos + sizeof(NUITKA_KAX) <= (size_t)rd) {
			const ut8 *yhit = rz_mem_mem(chunk + pos, (size_t)rd - pos, NUITKA_KAY_ZSTD, sizeof(NUITKA_KAY_ZSTD));
			const ut8 *khit = rz_mem_mem(chunk + pos, (size_t)rd - pos, NUITKA_KAX, sizeof(NUITKA_KAX));
			if (!yhit && !khit) {
				break;
			}
			bool is_kay = yhit && (!khit || yhit < khit);
			const ut8 *hit = is_kay ? yhit : khit;
			size_t rel = (size_t)(hit - chunk);
			ut64 abs_off = off + (ut64)rel;
			if (file_sz - abs_off >= NUITKA_MIN_FILE_BYTES) {
				if (arch_out) {
					NuitkaArchive *arch = nuitka_parse_at(buf, file_sz, abs_off, is_kay);
					if (arch) {
						*arch_out = arch;
						found = true;
						break;
					}
				} else if (nuitka_check_at(buf, file_sz, abs_off, is_kay)) {
					found = true;
					break;
				}
			}
			pos = rel + sizeof(NUITKA_KAX);
		}
		if (found || off + (ut64)rd >= file_sz || (size_t)rd <= overlap) {
			break;
		}
		off += (ut64)rd - overlap;
	}
	free(chunk);
	return found;
}

RZ_IPI bool rz_bin_nuitka_check_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, false);
	return nuitka_scan_header(buf, NULL);
}

RZ_IPI RZ_OWN NuitkaArchive *rz_bin_nuitka_new_from_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, NULL);
	NuitkaArchive *arch = NULL;
	nuitka_scan_header(buf, &arch);
	return arch;
}

RZ_IPI RZ_OWN RzBuffer *rz_bin_nuitka_extract_entry(RZ_NONNULL const NuitkaArchive *arch, RZ_NONNULL const NuitkaEntry *entry) {
	rz_return_val_if_fail(arch && arch->stream_buf && entry, NULL);
	ut64 ssz = rz_buf_size(arch->stream_buf);
	if (ssz == UT64_MAX || entry->offset > ssz || entry->size > ssz - entry->offset) {
		return NULL;
	}
	return rz_buf_new_slice(arch->stream_buf, entry->offset, entry->size);
}
