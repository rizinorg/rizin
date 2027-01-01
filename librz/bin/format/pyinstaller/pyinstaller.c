// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file pyinstaller.c
 * \brief Parser and extractor for PyInstaller CArchive (MEI) single-file bundles.
 */

#include "pyinstaller.h"
#if HAVE_ZLIB
#include <zlib.h>
#endif

#define PYI_COOKIE_V2_SIZE     24U
#define PYI_COOKIE_V3_SIZE     88U
#define PYI_PYLIBNAME_SIZE     64U
#define PYI_TOC_ENTRY_HDR_SIZE 18U
#define PYI_TAIL_SEARCH_WINDOW (128 * 1024)
#define PYI_MAX_ENTRIES        8192U
#define PYI_MAX_TOC_BYTES      (16U * 1024 * 1024)
#define PYI_MAGIC_MASK         0x5aU

// XOR-masked so the literal MEI cookie magic is not embedded verbatim in .rodata.
static const ut8 PYI_MAGIC_MASKED[PYINSTALLER_MAGIC_LEN] = {
	'M' ^ PYI_MAGIC_MASK, 'E' ^ PYI_MAGIC_MASK, 'I' ^ PYI_MAGIC_MASK,
	0x0c ^ PYI_MAGIC_MASK, 0x0b ^ PYI_MAGIC_MASK, 0x0a ^ PYI_MAGIC_MASK,
	0x0b ^ PYI_MAGIC_MASK, 0x0e ^ PYI_MAGIC_MASK
};

static void pyi_decode_magic(ut8 out[PYINSTALLER_MAGIC_LEN]) {
	volatile ut8 mask = PYI_MAGIC_MASK;
	for (size_t i = 0; i < PYINSTALLER_MAGIC_LEN; i++) {
		out[i] = PYI_MAGIC_MASKED[i] ^ mask;
	}
}

static void pyi_entry_free(PyInstallerEntry *e) {
	if (!e) {
		return;
	}
	free(e->name);
	free(e);
}

RZ_IPI void rz_bin_pyinstaller_free(RZ_NULLABLE PyInstallerArchive *arch) {
	if (!arch) {
		return;
	}
	rz_pvector_free(arch->entries);
	free(arch);
}

RZ_IPI const char *rz_bin_pyinstaller_type_name(ut8 typecode) {
	switch (typecode) {
	case 'm': return "Module";
	case 'M': return "Package";
	case 's': return "Script";
	case 'z': return "PYZ";
	case 'b': return "Binary";
	case 'x': return "Data";
	case 'd': return "RuntimeOption";
	case 'o': return "Option";
	case 'l': return "Splash";
	default: return "Unknown";
	}
}

static bool pyi_is_valid_pylibname(const ut8 *p) {
	size_t len = 0;
	while (len < PYI_PYLIBNAME_SIZE && p[len] != '\0') {
		if (p[len] < 0x20 || p[len] > 0x7e) {
			return false;
		}
		len++;
	}
	if (len == 0 || len == PYI_PYLIBNAME_SIZE || p[0] == ' ') {
		return false;
	}
	for (size_t i = len + 1; i < PYI_PYLIBNAME_SIZE; i++) {
		if (p[i] != '\0') {
			return false;
		}
	}
	return true;
}

static bool pyi_toc_has_valid_entry(RzBuffer *buf, ut64 toc_abs_off, ut32 toc_len, ut32 data_limit) {
	ut32 pos = 0;
	for (ut32 seen = 0; pos <= toc_len && toc_len - pos >= PYI_TOC_ENTRY_HDR_SIZE && seen < PYI_MAX_ENTRIES; seen++) {
		ut8 hdr[PYI_TOC_ENTRY_HDR_SIZE];
		if (rz_buf_read_at(buf, toc_abs_off + pos, hdr, sizeof(hdr)) != (st64)sizeof(hdr)) {
			return false;
		}
		ut32 esz = rz_read_be32(hdr);
		if (esz < PYI_TOC_ENTRY_HDR_SIZE || esz > toc_len - pos) {
			return false;
		}
		ut32 dpos = rz_read_be32(hdr + 4);
		ut32 dlen = rz_read_be32(hdr + 8);
		if (dpos <= data_limit && dlen <= data_limit - dpos) {
			return true;
		}
		pos += esz;
	}
	return false;
}

static bool pyi_validate_cookie(RzBuffer *buf, ut64 file_sz, ut64 abs_off, ut32 pkg_len, ut32 toc_off, ut32 toc_len, ut32 csz) {
	if (abs_off > file_sz || csz > file_sz - abs_off) {
		return false;
	}
	if (pkg_len < csz || toc_len < PYI_TOC_ENTRY_HDR_SIZE || toc_len > PYI_MAX_TOC_BYTES) {
		return false;
	}
	ut32 data_limit = pkg_len - csz;
	if (toc_off > data_limit || toc_len > data_limit - toc_off) {
		return false;
	}
	ut64 cookie_end = abs_off + csz;
	if (cookie_end < pkg_len) {
		return false;
	}
	ut64 overlay = cookie_end - pkg_len;
	return pyi_toc_has_valid_entry(buf, overlay + toc_off, toc_len, data_limit);
}

static bool pyi_find_cookie(RzBuffer *buf, ut64 *cookie_off_out, ut32 *cookie_sz_out) {
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || file_sz < PYI_COOKIE_V2_SIZE) {
		return false;
	}
	ut64 win_sz = RZ_MIN(file_sz, (ut64)PYI_TAIL_SEARCH_WINDOW);
	ut64 win_start = file_sz - win_sz;
	ut8 *tail = malloc((size_t)win_sz);
	if (!tail) {
		return false;
	}
	st64 rd = rz_buf_read_at(buf, win_start, tail, win_sz);
	if (rd < (st64)PYI_COOKIE_V2_SIZE) {
		free(tail);
		return false;
	}

	// Scan backwards so the real EOF cookie wins over embedded strings
	ut8 magic[PYINSTALLER_MAGIC_LEN];
	pyi_decode_magic(magic);
	bool found = false;
	ut64 best_off = 0;
	ut32 best_csz = 0;
	for (size_t pos = (size_t)rd - PYI_COOKIE_V2_SIZE + 1; pos > 0; pos--) {
		size_t idx = pos - 1;
		if (tail[idx] != magic[0] || memcmp(tail + idx, magic, PYINSTALLER_MAGIC_LEN) != 0) {
			continue;
		}
		ut32 pkg_len = rz_read_be32(tail + idx + 8);
		ut32 toc_off = rz_read_be32(tail + idx + 12);
		ut32 toc_len = rz_read_be32(tail + idx + 16);
		if (pkg_len < PYI_COOKIE_V2_SIZE || toc_len < PYI_TOC_ENTRY_HDR_SIZE ||
			toc_len > PYI_MAX_TOC_BYTES) {
			continue;
		}
		ut64 abs_off = win_start + idx;
		bool v3_fits = (size_t)rd - idx >= PYI_COOKIE_V3_SIZE;
		bool v3_ok = false;
		bool v3_named = false;
		if (v3_fits && pyi_validate_cookie(buf, file_sz, abs_off, pkg_len, toc_off, toc_len, PYI_COOKIE_V3_SIZE)) {
			v3_ok = true;
			v3_named = pyi_is_valid_pylibname(tail + idx + PYI_COOKIE_V2_SIZE);
		}
		if (v3_ok && v3_named) {
			best_off = abs_off;
			best_csz = PYI_COOKIE_V3_SIZE;
			found = true;
			break;
		}
		if (pyi_validate_cookie(buf, file_sz, abs_off, pkg_len, toc_off, toc_len, PYI_COOKIE_V2_SIZE)) {
			best_off = abs_off;
			best_csz = PYI_COOKIE_V2_SIZE;
			found = true;
			break;
		}
		if (v3_ok) {
			best_off = abs_off;
			best_csz = PYI_COOKIE_V3_SIZE;
			found = true;
			break;
		}
	}
	free(tail);
	if (found) {
		*cookie_off_out = best_off;
		*cookie_sz_out = best_csz;
	}
	return found;
}

RZ_IPI bool rz_bin_pyinstaller_check_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, false);
	ut64 coff = 0;
	ut32 csz = 0;
	return pyi_find_cookie(buf, &coff, &csz);
}

RZ_IPI RZ_OWN PyInstallerArchive *rz_bin_pyinstaller_new_from_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, NULL);
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || file_sz < PYI_COOKIE_V2_SIZE) {
		return NULL;
	}
	ut64 cookie_off = 0;
	ut32 cookie_sz = 0;
	if (!pyi_find_cookie(buf, &cookie_off, &cookie_sz)) {
		return NULL;
	}
	if (cookie_off > file_sz || cookie_sz > file_sz - cookie_off) {
		return NULL;
	}
	ut8 cookie[PYI_COOKIE_V3_SIZE] = { 0 };
	if (rz_buf_read_at(buf, cookie_off, cookie, cookie_sz) != (st64)cookie_sz) {
		return NULL;
	}

	ut32 pkg_len = rz_read_be32(cookie + 8);
	ut32 toc_off = rz_read_be32(cookie + 12);
	ut32 toc_len = rz_read_be32(cookie + 16);
	ut32 pyver = rz_read_be32(cookie + 20);
	if (pkg_len < cookie_sz || toc_len < PYI_TOC_ENTRY_HDR_SIZE || toc_len > PYI_MAX_TOC_BYTES) {
		return NULL;
	}
	ut32 data_limit = pkg_len - cookie_sz;
	if (toc_off > data_limit || toc_len > data_limit - toc_off) {
		return NULL;
	}
	ut64 cookie_end = cookie_off + cookie_sz;
	if (cookie_end < pkg_len) {
		return NULL;
	}
	ut64 overlay = cookie_end - pkg_len;

	PyInstallerArchive *arch = RZ_NEW0(PyInstallerArchive);
	if (!arch) {
		return NULL;
	}
	arch->overlay_offset = overlay;
	arch->pkg_len = pkg_len;
	arch->toc_offset = toc_off;
	arch->toc_len = toc_len;
	arch->pyver = pyver;
	if (cookie_sz == PYI_COOKIE_V3_SIZE) {
		memcpy(arch->pylibname, cookie + PYI_COOKIE_V2_SIZE, PYI_PYLIBNAME_SIZE);
		arch->pylibname[PYI_PYLIBNAME_SIZE] = '\0';
	}
	arch->entries = rz_pvector_new((RzPVectorFree)pyi_entry_free);
	if (!arch->entries) {
		rz_bin_pyinstaller_free(arch);
		return NULL;
	}

	ut8 *toc = malloc(toc_len);
	if (!toc) {
		rz_bin_pyinstaller_free(arch);
		return NULL;
	}
	if (rz_buf_read_at(buf, overlay + toc_off, toc, toc_len) != (st64)toc_len) {
		free(toc);
		rz_bin_pyinstaller_free(arch);
		return NULL;
	}

	size_t pos = 0;
	while (pos <= toc_len && toc_len - pos >= PYI_TOC_ENTRY_HDR_SIZE && rz_pvector_len(arch->entries) < PYI_MAX_ENTRIES) {
		ut32 esz = rz_read_be32(toc + pos);
		if (esz < PYI_TOC_ENTRY_HDR_SIZE || esz > toc_len - pos) {
			break;
		}
		ut32 dpos = rz_read_be32(toc + pos + 4);
		ut32 dlen = rz_read_be32(toc + pos + 8);
		ut32 ulen = rz_read_be32(toc + pos + 12);
		ut8 cflag = toc[pos + 16];
		ut8 tcode = toc[pos + 17];
		size_t name_max = esz - PYI_TOC_ENTRY_HDR_SIZE;
		size_t name_len = 0;
		while (name_len < name_max && toc[pos + PYI_TOC_ENTRY_HDR_SIZE + name_len] != '\0') {
			name_len++;
		}
		if (dpos <= data_limit && dlen <= data_limit - dpos) {
			PyInstallerEntry *ent = RZ_NEW0(PyInstallerEntry);
			if (ent) {
				ent->offset = overlay + dpos;
				ent->dlen = dlen;
				ent->ulen = ulen;
				ent->cflag = cflag;
				ent->typecode = tcode;
				ent->name = name_len ? rz_str_ndup((const char *)(toc + pos + PYI_TOC_ENTRY_HDR_SIZE), name_len) : rz_str_dup("unnamed");
				if (!ent->name || !rz_pvector_push(arch->entries, ent)) {
					pyi_entry_free(ent);
				}
			}
		}
		pos += esz;
	}
	free(toc);

	if (rz_pvector_empty(arch->entries)) {
		rz_bin_pyinstaller_free(arch);
		return NULL;
	}
	return arch;
}

static RZ_OWN ut8 *pyi_inflate_bounded(const ut8 *src, ut32 src_len, size_t max_out, size_t *dst_len_out) {
#if HAVE_ZLIB
	z_stream stream;
	memset(&stream, 0, sizeof(stream));
	stream.next_in = (Bytef *)src;
	stream.avail_in = (uInt)src_len;
	if (inflateInit2(&stream, MAX_WBITS) != Z_OK) {
		return NULL;
	}

	ut8 *dst = NULL;
	size_t out_cap = 0;
	ut8 probe = 0;
	int err = Z_OK;
	do {
		if (stream.avail_out == 0) {
			if (out_cap >= max_out) {
				// Probe with 1 byte so trailers still finish while extra output is rejected.
				stream.next_out = &probe;
				stream.avail_out = 1;
			} else {
				size_t next_cap;
				if (out_cap == 0) {
					size_t initial = (size_t)src_len <= max_out / 2 ? (size_t)src_len * 2 : max_out;
					next_cap = RZ_MAX(initial, RZ_MIN(max_out, (size_t)64));
				} else {
					next_cap = out_cap <= max_out / 2 ? out_cap * 2 : max_out;
				}
				ut8 *tmp = realloc(dst, next_cap);
				if (!tmp) {
					goto err_exit;
				}
				dst = tmp;
				out_cap = next_cap;
				stream.next_out = dst + stream.total_out;
				stream.avail_out = (uInt)(out_cap - stream.total_out);
			}
		}
		err = inflate(&stream, Z_NO_FLUSH);
		if (stream.total_out > max_out || (err != Z_OK && err != Z_STREAM_END)) {
			goto err_exit;
		}
	} while (err != Z_STREAM_END);

	*dst_len_out = (size_t)stream.total_out;
	inflateEnd(&stream);
	if (!dst) {
		return calloc(1, 1);
	}
	return dst;

err_exit:
	inflateEnd(&stream);
	free(dst);
	return NULL;
#else
	(void)src;
	(void)src_len;
	(void)max_out;
	(void)dst_len_out;
	return NULL;
#endif
}

RZ_IPI RZ_OWN RzBuffer *rz_bin_pyinstaller_extract_entry(RZ_NONNULL RzBuffer *buf, RZ_NONNULL const PyInstallerEntry *entry, ut64 max_bytes) {
	rz_return_val_if_fail(buf && entry, NULL);
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || entry->offset > file_sz || entry->dlen > file_sz - entry->offset) {
		return NULL;
	}
	if (!entry->cflag) {
		return rz_buf_new_slice(buf, entry->offset, entry->dlen);
	}
	ut64 cap = RZ_MIN(max_bytes, PYI_MAX_EXTRACT_BYTES);
	if (entry->dlen == 0 || entry->dlen > PYI_MAX_EXTRACT_BYTES || entry->ulen > cap) {
		return NULL;
	}
	ut8 *comp = malloc(entry->dlen);
	if (!comp) {
		return NULL;
	}
	if (rz_buf_read_at(buf, entry->offset, comp, entry->dlen) != (st64)entry->dlen) {
		free(comp);
		return NULL;
	}
	size_t dst_len = 0;
	ut8 *plain = pyi_inflate_bounded(comp, entry->dlen, (size_t)entry->ulen, &dst_len);
	free(comp);
	if (!plain || dst_len != (size_t)entry->ulen) {
		free(plain);
		return NULL;
	}
	RzBuffer *out = rz_buf_new_with_pointers(plain, (ut64)dst_len, true);
	if (!out) {
		free(plain);
		return NULL;
	}
	return out;
}
