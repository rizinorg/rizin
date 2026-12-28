// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file autoit.c
 * \brief Parser and extractor for compiled AutoIt3 EA06 executables (AU3!EA06).
 *        Implements AutoIt3 EA06 LAME/RanRot decryption and EA06 LZSS decompression.
 */

#include "autoit.h"

#define AUTOIT_EA06_SIG_LEN      24U
#define AUTOIT_EA06_SIG_MASK     0x5aU
#define AUTOIT_SCAN_CHUNK_BYTES  (1024U * 1024U)
#define AUTOIT_MAX_SCAN_BYTES    (16U * 1024U * 1024U)
#define AUTOIT_MAX_ENTRIES       256U
#define AUTOIT_MAX_STR_CHARS     1024U
#define AUTOIT_MAX_EXTRACT_BYTES (32U * 1024U * 1024U)

// XOR-masked so the literal signature is not embedded verbatim in .rodata.
static const ut8 AUTOIT_EA06_SIG_MASKED[AUTOIT_EA06_SIG_LEN] = {
	0xa3 ^ AUTOIT_EA06_SIG_MASK, 0x48 ^ AUTOIT_EA06_SIG_MASK,
	0x4b ^ AUTOIT_EA06_SIG_MASK, 0xbe ^ AUTOIT_EA06_SIG_MASK,
	0x98 ^ AUTOIT_EA06_SIG_MASK, 0x6c ^ AUTOIT_EA06_SIG_MASK,
	0x4a ^ AUTOIT_EA06_SIG_MASK, 0xa9 ^ AUTOIT_EA06_SIG_MASK,
	0x99 ^ AUTOIT_EA06_SIG_MASK, 0x4c ^ AUTOIT_EA06_SIG_MASK,
	0x53 ^ AUTOIT_EA06_SIG_MASK, 0x0a ^ AUTOIT_EA06_SIG_MASK,
	0x86 ^ AUTOIT_EA06_SIG_MASK, 0xd6 ^ AUTOIT_EA06_SIG_MASK,
	0x48 ^ AUTOIT_EA06_SIG_MASK, 0x7d ^ AUTOIT_EA06_SIG_MASK,
	'A' ^ AUTOIT_EA06_SIG_MASK, 'U' ^ AUTOIT_EA06_SIG_MASK,
	'3' ^ AUTOIT_EA06_SIG_MASK, '!' ^ AUTOIT_EA06_SIG_MASK,
	'E' ^ AUTOIT_EA06_SIG_MASK, 'A' ^ AUTOIT_EA06_SIG_MASK,
	'0' ^ AUTOIT_EA06_SIG_MASK, '6' ^ AUTOIT_EA06_SIG_MASK
};

static void autoit_decode_sig(ut8 out[AUTOIT_EA06_SIG_LEN]) {
	volatile ut8 mask = AUTOIT_EA06_SIG_MASK;
	for (size_t i = 0; i < AUTOIT_EA06_SIG_LEN; i++) {
		out[i] = AUTOIT_EA06_SIG_MASKED[i] ^ mask;
	}
}

static void autoit_entry_free(AutoItEntry *e) {
	if (!e) {
		return;
	}
	free(e->type_tag);
	free(e->path);
	free(e);
}

RZ_IPI void rz_bin_autoit_free(RZ_NULLABLE AutoItArchive *arch) {
	if (!arch) {
		return;
	}
	rz_pvector_free(arch->entries);
	free(arch);
}

typedef struct {
	ut32 s[17];
	int p1;
	int p2;
} AutoItLamePrng;

static inline ut32 rotl32(ut32 v, ut32 k) {
	return (v << k) | (v >> (32U - k));
}

static ut32 lame_next_u32(AutoItLamePrng *st) {
	ut32 v = rotl32(st->s[st->p1], 9) + rotl32(st->s[st->p2], 13);
	st->s[st->p1] = v;
	st->p1 = st->p1 ? (st->p1 - 1) : 16;
	st->p2 = st->p2 ? (st->p2 - 1) : 16;
	return v;
}

static void lame_init(AutoItLamePrng *st, ut32 seed) {
	ut32 x = seed;
	for (int i = 0; i < 17; i++) {
		x = 1U - x * 0x53a9b4fbU;
		st->s[i] = x;
	}
	st->p1 = 0;
	st->p2 = 10;
	for (int i = 0; i < 9; i++) {
		(void)lame_next_u32(st);
	}
}

static void lame_crypt(ut8 *buf, size_t len, ut32 seed) {
	AutoItLamePrng st;
	lame_init(&st, seed);
	for (size_t i = 0; i < len; i++) {
		(void)lame_next_u32(&st);
		ut8 k = (ut8)(lame_next_u32(&st) >> 24);
		buf[i] ^= k;
	}
}

static char *utf16le_to_ascii(const ut8 *src, size_t nchars) {
	char *out = malloc(nchars + 1);
	if (!out) {
		return NULL;
	}
	for (size_t i = 0; i < nchars; i++) {
		ut16 ch = rz_read_le16(src + i * 2);
		out[i] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '?';
	}
	out[nchars] = '\0';
	return out;
}

static bool autoit_read_entry(RzBuffer *buf, ut64 pos, ut64 file_sz, ut64 *next_pos, AutoItEntry **ent_out) {
	if (pos > file_sz || file_sz - pos < 4) {
		return false;
	}
	ut8 tag[4];
	if (rz_buf_read_at(buf, pos, tag, 4) != 4) {
		return false;
	}
	lame_crypt(tag, 4, 0x18eeU);
	if (memcmp(tag, "FILE", 4) != 0) {
		return false;
	}
	pos += 4;

	ut32 raw_tlen = 0;
	if (file_sz - pos < 4 || !rz_buf_read_le32_at(buf, pos, &raw_tlen)) {
		return false;
	}
	pos += 4;
	ut32 tlen = raw_tlen ^ 0xadbcU;
	if (tlen > AUTOIT_MAX_STR_CHARS || (ut64)tlen * 2 > file_sz - pos) {
		return false;
	}
	char *type_tag = NULL;
	if (ent_out) {
		ut8 *tbuf = malloc((size_t)tlen * 2 + 1);
		if (!tbuf || (tlen > 0 && rz_buf_read_at(buf, pos, tbuf, (ut64)tlen * 2) != (st64)tlen * 2)) {
			free(tbuf);
			return false;
		}
		lame_crypt(tbuf, (size_t)tlen * 2, 0xb33fU + tlen);
		type_tag = utf16le_to_ascii(tbuf, tlen);
		free(tbuf);
	}
	pos += (ut64)tlen * 2;

	ut32 raw_plen = 0;
	if (file_sz - pos < 4 || !rz_buf_read_le32_at(buf, pos, &raw_plen)) {
		free(type_tag);
		return false;
	}
	pos += 4;
	ut32 plen = raw_plen ^ 0xf820U;
	if (plen > AUTOIT_MAX_STR_CHARS || (ut64)plen * 2 > file_sz - pos) {
		free(type_tag);
		return false;
	}
	char *path = NULL;
	if (ent_out) {
		ut8 *pbuf = malloc((size_t)plen * 2 + 1);
		if (!pbuf || (plen > 0 && rz_buf_read_at(buf, pos, pbuf, (ut64)plen * 2) != (st64)plen * 2)) {
			free(pbuf);
			free(type_tag);
			return false;
		}
		lame_crypt(pbuf, (size_t)plen * 2, 0xf479U + plen);
		path = utf16le_to_ascii(pbuf, plen);
		free(pbuf);
	}
	pos += (ut64)plen * 2;

	// comp(1) + csz(4) + usz(4) + crc(4) + timestamps(16) = 29 bytes
	if (file_sz - pos < 29) {
		free(type_tag);
		free(path);
		return false;
	}
	ut8 meta29[29];
	if (rz_buf_read_at(buf, pos, meta29, 29) != 29) {
		free(type_tag);
		free(path);
		return false;
	}
	pos += 29;
	ut8 comp = meta29[0];
	ut32 csz = rz_read_le32(meta29 + 1) ^ 0x87bcU;
	ut32 usz = rz_read_le32(meta29 + 5) ^ 0x87bcU;
	ut32 crc = rz_read_le32(meta29 + 9) ^ 0xa685U;
	if (csz > file_sz - pos) {
		free(type_tag);
		free(path);
		return false;
	}

	if (ent_out) {
		AutoItEntry *ent = RZ_NEW0(AutoItEntry);
		if (!ent) {
			free(type_tag);
			free(path);
			return false;
		}
		ent->data_offset = pos;
		ent->comp_size = csz;
		ent->uncomp_size = usz;
		ent->crc = crc;
		ent->is_compressed = (comp != 0);
		ent->type_tag = type_tag ? type_tag : rz_str_dup("FILE");
		ent->path = path ? path : rz_str_dup("unnamed");
		*ent_out = ent;
	}
	if (next_pos) {
		*next_pos = pos + csz;
	}
	return true;
}

#define AUTOIT_MAX_PE_SECTS 96U

static bool autoit_scan_range(RzBuffer *buf, ut64 file_sz, ut64 range_start, ut64 range_end,
	const ut8 sig[AUTOIT_EA06_SIG_LEN], ut64 *off_out) {
	if (range_start >= range_end || range_end > file_sz || range_end - range_start < AUTOIT_EA06_SIG_LEN) {
		return false;
	}
	ut64 span = range_end - range_start;
	size_t chunk_sz = (size_t)RZ_MIN(span, (ut64)AUTOIT_SCAN_CHUNK_BYTES);
	ut8 *data = malloc(chunk_sz);
	if (!data) {
		return false;
	}
	bool found = false;
	ut64 off = range_start;
	const ut64 overlap = AUTOIT_EA06_SIG_LEN - 1;
	while (off < range_end) {
		ut64 to_read = RZ_MIN((ut64)chunk_sz, range_end - off);
		st64 rd = rz_buf_read_at(buf, off, data, to_read);
		if (rd < (st64)AUTOIT_EA06_SIG_LEN) {
			break;
		}
		size_t pos = 0;
		while (pos + AUTOIT_EA06_SIG_LEN <= (size_t)rd) {
			const ut8 *hit = rz_mem_mem(data + pos, (size_t)rd - pos, sig, AUTOIT_EA06_SIG_LEN);
			if (!hit) {
				break;
			}
			size_t rel = (size_t)(hit - data);
			ut64 cand_off = off + (ut64)rel;
			if (cand_off <= file_sz - 44 &&
				autoit_read_entry(buf, cand_off + 40, file_sz, NULL, NULL)) {
				*off_out = cand_off;
				found = true;
				break;
			}
			pos = rel + 1;
		}
		if (found || off + (ut64)rd >= range_end || (ut64)rd <= overlap) {
			break;
		}
		off += (ut64)rd - overlap;
	}
	free(data);
	return found;
}

static bool autoit_parse_pe_layout(RzBuffer *buf, ut64 file_sz,
	ut64 *overlay_off, ut64 *rsrc_off, ut64 *rsrc_sz) {
	*overlay_off = file_sz;
	*rsrc_off = 0;
	*rsrc_sz = 0;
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
	if (nsects == 0 || nsects > AUTOIT_MAX_PE_SECTS ||
		sec_off > file_sz || (ut64)nsects * 40 > file_sz - sec_off) {
		return false;
	}
	ut64 max_end = sec_off + (ut64)nsects * 40;
	for (ut16 i = 0; i < nsects; i++) {
		ut8 sh[40];
		if (rz_buf_read_at(buf, sec_off + (ut64)i * 40, sh, sizeof(sh)) != (st64)sizeof(sh)) {
			return false;
		}
		ut32 raw_sz = rz_read_le32(sh + 16);
		ut32 raw_ptr = rz_read_le32(sh + 20);
		if (raw_sz == 0) {
			continue;
		}
		ut64 end = (ut64)raw_ptr + raw_sz;
		if (end > max_end) {
			max_end = end;
		}
		if (!memcmp(sh, ".rsrc\0\0\0", 8) && raw_ptr < file_sz) {
			*rsrc_off = raw_ptr;
			*rsrc_sz = RZ_MIN((ut64)raw_sz, file_sz - raw_ptr);
		}
	}
	*overlay_off = RZ_MIN(max_end, file_sz);
	return true;
}

static bool autoit_find_sig(RzBuffer *buf, ut64 *off_out) {
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || file_sz < 44) {
		return false;
	}
	ut8 hdr4[4];
	if (rz_buf_read_at(buf, 0, hdr4, sizeof(hdr4)) != (st64)sizeof(hdr4)) {
		return false;
	}
	// AutoIt3 EA06 only wraps Windows PE executables or standalone .a3x scripts
	ut32 magic_be = rz_read_be32(hdr4);
	if (magic_be == 0x7f454c46U || magic_be == 0xfeedfaceU || magic_be == 0xcefaedfeU ||
		magic_be == 0xfeedfacfU || magic_be == 0xcffaedfeU || magic_be == 0xcafebabeU) {
		return false;
	}

	ut8 sig[AUTOIT_EA06_SIG_LEN];
	autoit_decode_sig(sig);

	if (hdr4[0] == 'M' && hdr4[1] == 'Z') {
		ut64 overlay_off = 0, rsrc_off = 0, rsrc_sz = 0;
		if (autoit_parse_pe_layout(buf, file_sz, &overlay_off, &rsrc_off, &rsrc_sz)) {
			if (overlay_off < file_sz && file_sz - overlay_off >= 44) {
				ut64 ov_end = overlay_off + RZ_MIN(file_sz - overlay_off, (ut64)AUTOIT_MAX_SCAN_BYTES);
				if (autoit_scan_range(buf, file_sz, overlay_off, ov_end, sig, off_out)) {
					return true;
				}
			}
			if (rsrc_sz >= 44) {
				ut64 rs_end = rsrc_off + RZ_MIN(rsrc_sz, (ut64)AUTOIT_MAX_SCAN_BYTES);
				if (autoit_scan_range(buf, file_sz, rsrc_off, rs_end, sig, off_out)) {
					return true;
				}
			}
			return false;
		}
	}

	ut64 scan_limit = RZ_MIN(file_sz, (ut64)AUTOIT_MAX_SCAN_BYTES);
	return autoit_scan_range(buf, file_sz, 0, scan_limit, sig, off_out);
}

RZ_IPI bool rz_bin_autoit_check_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, false);
	ut64 off = 0;
	return autoit_find_sig(buf, &off);
}

RZ_IPI RZ_OWN AutoItArchive *rz_bin_autoit_new_from_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, NULL);
	ut64 hdr_off = 0;
	if (!autoit_find_sig(buf, &hdr_off)) {
		return NULL;
	}
	ut64 file_sz = rz_buf_size(buf);
	// Skip 24-byte magic/version + 16-byte checksum/MD5
	ut64 pos = hdr_off + 40;

	AutoItArchive *arch = RZ_NEW0(AutoItArchive);
	if (!arch) {
		return NULL;
	}
	arch->header_offset = hdr_off;
	arch->entries = rz_pvector_new((RzPVectorFree)autoit_entry_free);
	if (!arch->entries) {
		rz_bin_autoit_free(arch);
		return NULL;
	}

	while (rz_pvector_len(arch->entries) < AUTOIT_MAX_ENTRIES) {
		AutoItEntry *ent = NULL;
		ut64 next_pos = 0;
		if (!autoit_read_entry(buf, pos, file_sz, &next_pos, &ent)) {
			break;
		}
		if (!rz_pvector_push(arch->entries, ent)) {
			autoit_entry_free(ent);
			break;
		}
		pos = next_pos;
	}

	if (rz_pvector_empty(arch->entries)) {
		rz_bin_autoit_free(arch);
		return NULL;
	}
	return arch;
}

typedef struct {
	const ut8 *buf;
	size_t len;
	size_t byte_pos;
	ut32 bit_buf;
	int bits_left;
} AutoItBitReader;

static bool br_read_bits(AutoItBitReader *br, int n, ut32 *out) {
	ut32 val = 0;
	for (int i = 0; i < n; i++) {
		if (br->bits_left == 0) {
			if (br->byte_pos >= br->len) {
				return false;
			}
			br->bit_buf = br->buf[br->byte_pos++];
			br->bits_left = 8;
		}
		val = (val << 1) | ((br->bit_buf >> 7) & 1U);
		br->bit_buf = (br->bit_buf << 1) & 0xffU;
		br->bits_left--;
	}
	*out = val;
	return true;
}

static bool br_read_ea06_len(AutoItBitReader *br, ut32 *out) {
	static const int bit_counts[] = { 2, 3, 5, 8 };
	static const ut32 max_vals[] = { 3, 7, 31, 255 };
	ut32 total = 3;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bit_counts); i++) {
		ut32 v = 0;
		if (!br_read_bits(br, bit_counts[i], &v)) {
			return false;
		}
		total += v;
		if (v != max_vals[i]) {
			*out = total;
			return true;
		}
	}
	while (true) {
		ut32 v = 0;
		if (!br_read_bits(br, 8, &v)) {
			return false;
		}
		total += v;
		if (v != 255) {
			break;
		}
		if (total > AUTOIT_MAX_EXTRACT_BYTES) {
			return false;
		}
	}
	*out = total;
	return true;
}

static ut8 *autoit_decompress_ea06(const ut8 *src, size_t src_len, ut32 expected_uncomp_sz, size_t *out_len) {
	if (src_len < 8 || memcmp(src, "EA06", 4) != 0) {
		return NULL;
	}
	ut32 uncomp_sz = rz_read_be32(src + 4);
	if (uncomp_sz == 0 || uncomp_sz > AUTOIT_MAX_EXTRACT_BYTES || uncomp_sz != expected_uncomp_sz) {
		return NULL;
	}
	ut8 *dst = malloc(uncomp_sz);
	if (!dst) {
		return NULL;
	}
	AutoItBitReader br = {
		.buf = src + 8,
		.len = src_len - 8,
		.byte_pos = 0,
		.bit_buf = 0,
		.bits_left = 0,
	};
	size_t wp = 0;
	while (wp < uncomp_sz) {
		ut32 flag = 0;
		if (!br_read_bits(&br, 1, &flag)) {
			free(dst);
			return NULL;
		}
		if (flag == 1) {
			ut32 lit = 0;
			if (!br_read_bits(&br, 8, &lit)) {
				free(dst);
				return NULL;
			}
			dst[wp++] = (ut8)lit;
		} else {
			ut32 dist = 0, mlen = 0;
			if (!br_read_bits(&br, 15, &dist) || !br_read_ea06_len(&br, &mlen)) {
				free(dst);
				return NULL;
			}
			if (dist == 0 || dist > wp) {
				free(dst);
				return NULL;
			}
			for (ut32 i = 0; i < mlen && wp < uncomp_sz; i++) {
				dst[wp] = dst[wp - dist];
				wp++;
			}
		}
	}
	*out_len = wp;
	return dst;
}

RZ_IPI RZ_OWN RzBuffer *rz_bin_autoit_extract_entry(RZ_NONNULL RzBuffer *buf, RZ_NONNULL const AutoItEntry *entry) {
	rz_return_val_if_fail(buf && entry, NULL);
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || entry->comp_size == 0 || entry->comp_size > AUTOIT_MAX_EXTRACT_BYTES ||
		entry->data_offset > file_sz || entry->comp_size > file_sz - entry->data_offset) {
		return NULL;
	}
	ut8 *raw = malloc(entry->comp_size);
	if (!raw) {
		return NULL;
	}
	if (rz_buf_read_at(buf, entry->data_offset, raw, entry->comp_size) != (st64)entry->comp_size) {
		free(raw);
		return NULL;
	}
	lame_crypt(raw, entry->comp_size, 0x2477U);
	if (entry->is_compressed) {
		size_t out_len = 0;
		ut8 *plain = autoit_decompress_ea06(raw, entry->comp_size, entry->uncomp_size, &out_len);
		free(raw);
		if (!plain || out_len == 0) {
			free(plain);
			return NULL;
		}
		RzBuffer *b = rz_buf_new_with_pointers(plain, out_len, true);
		if (!b) {
			free(plain);
		}
		return b;
	}
	RzBuffer *b = rz_buf_new_with_pointers(raw, entry->comp_size, true);
	if (!b) {
		free(raw);
	}
	return b;
}
