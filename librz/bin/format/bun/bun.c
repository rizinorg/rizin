// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file bun.c
 * \brief Parser and extractor for Bun standalone executable bundles ("\n---- Bun! ----\n").
 */

#include "bun.h"

#define BUN_OFFSETS_SIZE       32U
#define BUN_TAIL_SEARCH_WINDOW (64 * 1024)
#define BUN_MAX_MODULES        4096U
#define BUN_MAX_NAME_LEN       1024U
#define BUN_TRAILER_MASK       0x5aU

// XOR-masked so the literal Bun trailer is not embedded verbatim in .rodata.
static const ut8 BUN_TRAILER_MASKED[BUN_TRAILER_LEN] = {
	'\n' ^ BUN_TRAILER_MASK, '-' ^ BUN_TRAILER_MASK, '-' ^ BUN_TRAILER_MASK, '-' ^ BUN_TRAILER_MASK,
	'-' ^ BUN_TRAILER_MASK, ' ' ^ BUN_TRAILER_MASK, 'B' ^ BUN_TRAILER_MASK, 'u' ^ BUN_TRAILER_MASK,
	'n' ^ BUN_TRAILER_MASK, '!' ^ BUN_TRAILER_MASK, ' ' ^ BUN_TRAILER_MASK, '-' ^ BUN_TRAILER_MASK,
	'-' ^ BUN_TRAILER_MASK, '-' ^ BUN_TRAILER_MASK, '-' ^ BUN_TRAILER_MASK, '\n' ^ BUN_TRAILER_MASK
};

static void bun_decode_trailer(ut8 out[BUN_TRAILER_LEN]) {
	volatile ut8 mask = BUN_TRAILER_MASK;
	for (size_t i = 0; i < BUN_TRAILER_LEN; i++) {
		out[i] = BUN_TRAILER_MASKED[i] ^ mask;
	}
}

static void bun_entry_free(BunModuleEntry *e) {
	if (!e) {
		return;
	}
	free(e->name);
	free(e);
}

RZ_IPI void rz_bin_bun_free(RZ_NULLABLE BunBundle *bundle) {
	if (!bundle) {
		return;
	}
	rz_pvector_free(bundle->entries);
	free(bundle);
}

static bool bun_try_parse_table(RzBuffer *buf, ut64 base, ut64 byte_cnt, ut32 mod_off, ut32 mod_len,
	size_t stride, RZ_NULLABLE RzPVector /*<BunModuleEntry *>*/ *entries) {
	if (stride < 36 || mod_len % stride != 0) {
		return false;
	}
	size_t count = mod_len / stride;
	if (count == 0 || count > BUN_MAX_MODULES) {
		return false;
	}
	ut8 *tbl = malloc(mod_len);
	if (!tbl) {
		return false;
	}
	if (rz_buf_read_at(buf, base + mod_off, tbl, mod_len) != (st64)mod_len) {
		free(tbl);
		return false;
	}
	for (size_t i = 0; i < count; i++) {
		const ut8 *rec = tbl + i * stride;
		ut32 name_off = rz_read_le32(rec + 0);
		ut32 name_len = rz_read_le32(rec + 4);
		ut32 cont_off = rz_read_le32(rec + 8);
		ut32 cont_len = rz_read_le32(rec + 12);
		if (name_len == 0 || name_len > BUN_MAX_NAME_LEN ||
			(ut64)name_off + name_len > byte_cnt ||
			(ut64)cont_off + cont_len > byte_cnt) {
			free(tbl);
			if (entries) {
				rz_pvector_clear(entries);
			}
			return false;
		}
		if (!entries) {
			if (i == 0) {
				char name_buf[BUN_MAX_NAME_LEN + 1];
				if (rz_buf_read_at(buf, base + name_off, (ut8 *)name_buf, name_len) != (st64)name_len) {
					free(tbl);
					return false;
				}
				name_buf[name_len] = '\0';
				if (!strstr(name_buf, "$bunfs") && !strstr(name_buf, "~BUN") && name_buf[0] != '/') {
					free(tbl);
					return false;
				}
			}
			continue;
		}
		char *name = malloc((size_t)name_len + 1);
		if (!name) {
			free(tbl);
			rz_pvector_clear(entries);
			return false;
		}
		if (rz_buf_read_at(buf, base + name_off, (ut8 *)name, name_len) != (st64)name_len) {
			free(name);
			free(tbl);
			rz_pvector_clear(entries);
			return false;
		}
		name[name_len] = '\0';
		if (i == 0 && !strstr(name, "$bunfs") && !strstr(name, "~BUN") && name[0] != '/') {
			free(name);
			free(tbl);
			rz_pvector_clear(entries);
			return false;
		}
		BunModuleEntry *ent = RZ_NEW0(BunModuleEntry);
		if (!ent) {
			free(name);
			free(tbl);
			rz_pvector_clear(entries);
			return false;
		}
		ent->name = name;
		ent->offset = base + cont_off;
		ent->size = cont_len;
		if (!rz_pvector_push(entries, ent)) {
			bun_entry_free(ent);
			free(tbl);
			rz_pvector_clear(entries);
			return false;
		}
	}
	free(tbl);
	return entries ? !rz_pvector_empty(entries) : true;
}

static bool bun_scan(RzBuffer *buf, RZ_NULLABLE BunBundle **out) {
	if (out) {
		*out = NULL;
	}
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || file_sz < BUN_OFFSETS_SIZE + BUN_TRAILER_LEN) {
		return false;
	}
	ut64 win_sz = RZ_MIN(file_sz, (ut64)BUN_TAIL_SEARCH_WINDOW);
	ut64 win_start = file_sz - win_sz;
	ut8 *tail = malloc((size_t)win_sz);
	if (!tail) {
		return false;
	}
	st64 rd = rz_buf_read_at(buf, win_start, tail, win_sz);
	if (rd < (st64)(BUN_OFFSETS_SIZE + BUN_TRAILER_LEN)) {
		free(tail);
		return false;
	}

	ut8 trailer[BUN_TRAILER_LEN];
	bun_decode_trailer(trailer);
	BunBundle *bundle = NULL;
	bool found = false;
	for (size_t pos = (size_t)rd - BUN_TRAILER_LEN + 1; pos > BUN_OFFSETS_SIZE; pos--) {
		size_t idx = pos - 1;
		if (tail[idx] != trailer[0] || memcmp(tail + idx, trailer, BUN_TRAILER_LEN) != 0) {
			continue;
		}
		ut64 abs_tpos = win_start + idx;
		const ut8 *off_buf = tail + idx - BUN_OFFSETS_SIZE;
		ut64 byte_cnt = rz_read_le64(off_buf + 0);
		ut32 mod_off = rz_read_le32(off_buf + 8);
		ut32 mod_len = rz_read_le32(off_buf + 12);
		if (byte_cnt == 0 || byte_cnt > abs_tpos - BUN_OFFSETS_SIZE ||
			mod_len < 36 || (ut64)mod_off + mod_len > byte_cnt) {
			continue;
		}
		ut64 base = (abs_tpos - BUN_OFFSETS_SIZE) - byte_cnt;
		if (!out) {
			if (bun_try_parse_table(buf, base, byte_cnt, mod_off, mod_len, 36, NULL) ||
				bun_try_parse_table(buf, base, byte_cnt, mod_off, mod_len, 52, NULL)) {
				found = true;
				break;
			}
			continue;
		}
		if (!bundle) {
			bundle = RZ_NEW0(BunBundle);
			if (!bundle) {
				break;
			}
			bundle->entries = rz_pvector_new((RzPVectorFree)bun_entry_free);
			if (!bundle->entries) {
				rz_bin_bun_free(bundle);
				bundle = NULL;
				break;
			}
		}
		// Bun 1.0/1.1 uses 36-byte module records; Bun 1.2+ uses 52-byte records
		if (bun_try_parse_table(buf, base, byte_cnt, mod_off, mod_len, 36, bundle->entries) ||
			bun_try_parse_table(buf, base, byte_cnt, mod_off, mod_len, 52, bundle->entries)) {
			bundle->bundle_base = base;
			bundle->entry_point_id = rz_read_le32(off_buf + 16);
			bundle->flags = rz_read_le32(off_buf + 28);
			found = true;
			break;
		}
	}
	free(tail);
	if (!found) {
		rz_bin_bun_free(bundle);
		return false;
	}
	if (out) {
		*out = bundle;
	}
	return true;
}

RZ_IPI RZ_OWN BunBundle *rz_bin_bun_new_from_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, NULL);
	BunBundle *bundle = NULL;
	if (!bun_scan(buf, &bundle)) {
		return NULL;
	}
	return bundle;
}

RZ_IPI bool rz_bin_bun_check_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, false);
	return bun_scan(buf, NULL);
}

RZ_IPI RZ_OWN RzBuffer *rz_bin_bun_extract_entry(RZ_NONNULL RzBuffer *buf, RZ_NONNULL const BunModuleEntry *entry) {
	rz_return_val_if_fail(buf && entry, NULL);
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || entry->offset > file_sz || entry->size > file_sz - entry->offset) {
		return NULL;
	}
	return rz_buf_new_slice(buf, entry->offset, entry->size);
}
