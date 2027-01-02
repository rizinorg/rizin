// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "apphost.h"
#if HAVE_ZLIB
#include <zlib.h>
#endif

// Official .NET Single-File Bundle signature: SHA-256(".net core bundle")
// XOR-masked so the literal signature is not embedded verbatim in .rodata.
#define DOTNET_BUNDLE_SIG_MASK 0x5aU
static const ut8 DOTNET_BUNDLE_SIGNATURE_MASKED[32] = {
	0x8b ^ DOTNET_BUNDLE_SIG_MASK, 0x12 ^ DOTNET_BUNDLE_SIG_MASK,
	0x02 ^ DOTNET_BUNDLE_SIG_MASK, 0xb9 ^ DOTNET_BUNDLE_SIG_MASK,
	0x6a ^ DOTNET_BUNDLE_SIG_MASK, 0x61 ^ DOTNET_BUNDLE_SIG_MASK,
	0x20 ^ DOTNET_BUNDLE_SIG_MASK, 0x38 ^ DOTNET_BUNDLE_SIG_MASK,
	0x72 ^ DOTNET_BUNDLE_SIG_MASK, 0x7b ^ DOTNET_BUNDLE_SIG_MASK,
	0x93 ^ DOTNET_BUNDLE_SIG_MASK, 0x02 ^ DOTNET_BUNDLE_SIG_MASK,
	0x14 ^ DOTNET_BUNDLE_SIG_MASK, 0xd7 ^ DOTNET_BUNDLE_SIG_MASK,
	0xa0 ^ DOTNET_BUNDLE_SIG_MASK, 0x32 ^ DOTNET_BUNDLE_SIG_MASK,
	0x13 ^ DOTNET_BUNDLE_SIG_MASK, 0xf5 ^ DOTNET_BUNDLE_SIG_MASK,
	0xb9 ^ DOTNET_BUNDLE_SIG_MASK, 0xe6 ^ DOTNET_BUNDLE_SIG_MASK,
	0xef ^ DOTNET_BUNDLE_SIG_MASK, 0xae ^ DOTNET_BUNDLE_SIG_MASK,
	0x33 ^ DOTNET_BUNDLE_SIG_MASK, 0x18 ^ DOTNET_BUNDLE_SIG_MASK,
	0xee ^ DOTNET_BUNDLE_SIG_MASK, 0x3b ^ DOTNET_BUNDLE_SIG_MASK,
	0x2d ^ DOTNET_BUNDLE_SIG_MASK, 0xce ^ DOTNET_BUNDLE_SIG_MASK,
	0x24 ^ DOTNET_BUNDLE_SIG_MASK, 0xb3 ^ DOTNET_BUNDLE_SIG_MASK,
	0x6a ^ DOTNET_BUNDLE_SIG_MASK, 0xae ^ DOTNET_BUNDLE_SIG_MASK
};

#define DOTNET_APPHOST_CHUNK_SIZE     (256U * 1024U)
#define DOTNET_APPHOST_MAX_SCAN_BYTES (4U * 1024U * 1024U)
#define DOTNET_APPHOST_MAX_PE_SECTS   96U

static void apphost_decode_sig(ut8 out[32]) {
	volatile ut8 mask = DOTNET_BUNDLE_SIG_MASK;
	for (size_t i = 0; i < 32; i++) {
		out[i] = DOTNET_BUNDLE_SIGNATURE_MASKED[i] ^ mask;
	}
}

/**
 * \brief Reject plain PE binaries that have no overlay large enough for a bundle.
 *
 * Returns false only when \p buf is a well-formed PE whose raw section data ends
 * within 40 bytes of EOF; non-PE files (ELF, Mach-O, raw) return true.
 */
static bool apphost_pe_may_have_bundle(RzBuffer *buf, ut64 file_sz) {
	if (file_sz < 0x40) {
		return true;
	}
	ut8 dos[2];
	if (rz_buf_read_at(buf, 0, dos, 2) != 2 || dos[0] != 'M' || dos[1] != 'Z') {
		return true;
	}
	ut32 e_lfanew = 0;
	if (!rz_buf_read_le32_at(buf, 0x3c, &e_lfanew) || e_lfanew < 4 ||
		(ut64)e_lfanew > file_sz - 24) {
		return true;
	}
	ut8 pe_hdr[24];
	if (rz_buf_read_at(buf, e_lfanew, pe_hdr, sizeof(pe_hdr)) != (st64)sizeof(pe_hdr) ||
		memcmp(pe_hdr, "PE\0\0", 4) != 0) {
		return true;
	}
	ut16 nsects = rz_read_le16(pe_hdr + 6);
	ut16 opt_sz = rz_read_le16(pe_hdr + 20);
	ut64 sec_off = (ut64)e_lfanew + 24 + opt_sz;
	if (nsects == 0 || nsects > DOTNET_APPHOST_MAX_PE_SECTS ||
		sec_off > file_sz || (ut64)nsects * 40 > file_sz - sec_off) {
		return true;
	}
	ut64 max_end = sec_off + (ut64)nsects * 40;
	for (ut16 i = 0; i < nsects; i++) {
		ut8 sh[40];
		if (rz_buf_read_at(buf, sec_off + (ut64)i * 40, sh, sizeof(sh)) != (st64)sizeof(sh)) {
			return true;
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
	}
	return max_end <= file_sz && file_sz - max_end > 40;
}

RZ_IPI const char *rz_bin_dotnet_apphost_file_type_str(ut8 type) {
	switch (type) {
	case DOTNET_BUNDLE_FILE_ASSEMBLY: return "Assembly";
	case DOTNET_BUNDLE_FILE_NATIVE_BINARY: return "NativeBinary";
	case DOTNET_BUNDLE_FILE_DEPS_JSON: return "DepsJson";
	case DOTNET_BUNDLE_FILE_RUNTIME_CONFIG_JSON: return "RuntimeConfigJson";
	case DOTNET_BUNDLE_FILE_SYMBOLS: return "Symbols";
	default: return "Unknown";
	}
}

static void bundle_entry_free(DotNetBundleEntry *e) {
	if (!e) {
		return;
	}
	free(e->relative_path);
	free(e);
}

RZ_IPI void rz_bin_dotnet_apphost_free(RZ_NULLABLE DotNetAppHostBundle *bundle) {
	if (!bundle) {
		return;
	}
	free(bundle->bundle_id);
	rz_pvector_free(bundle->entries);
	free(bundle);
}

static bool read_7bit_uint(RzBuffer *buf, ut64 *off, ut64 file_sz, ut32 *out) {
	if (*off > file_sz) {
		return false;
	}
	ut32 val = 0;
	unsigned int shift = 0;
	for (unsigned int i = 0; i < 5; i++) {
		if (*off >= file_sz) {
			return false;
		}
		ut8 b = 0;
		if (!rz_buf_read8_at(buf, *off, &b)) {
			return false;
		}
		(*off)++;
		if (i == 4 && (b & 0xf0U) != 0) {
			return false;
		}
		val |= (ut32)(b & 0x7fU) << shift;
		if (!(b & 0x80U)) {
			*out = val;
			return true;
		}
		shift += 7;
	}
	return false;
}

static char *read_7bit_string(RzBuffer *buf, ut64 *off, ut64 file_sz, ut32 max_len) {
	ut32 slen = 0;
	if (!read_7bit_uint(buf, off, file_sz, &slen) || slen > max_len || slen > file_sz - *off) {
		return NULL;
	}
	char *s = malloc((size_t)slen + 1);
	if (!s) {
		return NULL;
	}
	if (slen > 0 && rz_buf_read_at(buf, *off, (ut8 *)s, slen) != (st64)slen) {
		free(s);
		return NULL;
	}
	if (slen > 0 && memchr(s, '\0', slen)) {
		free(s);
		return NULL;
	}
	s[slen] = '\0';
	*off += slen;
	return s;
}

static bool skip_7bit_string(RzBuffer *buf, ut64 *off, ut64 file_sz, ut32 max_len) {
	ut32 slen = 0;
	if (!read_7bit_uint(buf, off, file_sz, &slen) || slen > max_len || slen > file_sz - *off) {
		return false;
	}
	ut8 tmp[DOTNET_APPHOST_MAX_PATH_LEN];
	if (slen > sizeof(tmp)) {
		return false;
	}
	if (slen > 0) {
		if (rz_buf_read_at(buf, *off, tmp, slen) != (st64)slen) {
			return false;
		}
		if (memchr(tmp, '\0', slen)) {
			return false;
		}
	}
	*off += slen;
	return true;
}

static bool parse_bundle_at(RzBuffer *buf, ut64 hdr_off, ut64 file_sz, DotNetAppHostBundle **out) {
	if (out) {
		*out = NULL;
	}
	if (file_sz == UT64_MAX || hdr_off == 0 || hdr_off > file_sz || file_sz - hdr_off < 13) {
		return false;
	}
	ut32 maj = 0, minv = 0;
	st32 fcount = 0;
	if (!rz_buf_read_le32_at(buf, hdr_off, &maj) ||
		!rz_buf_read_le32_at(buf, hdr_off + 4, &minv) ||
		!rz_buf_read_le32_at(buf, hdr_off + 8, (ut32 *)&fcount)) {
		return false;
	}
	if (maj < 1 || maj > 6 || minv != 0 || fcount < 1 || (ut32)fcount > DOTNET_APPHOST_MAX_FILES) {
		return false;
	}
	ut64 cur = hdr_off + 12;
	char *bundle_id = NULL;
	if (out) {
		bundle_id = read_7bit_string(buf, &cur, file_sz, 256);
		if (!bundle_id) {
			return false;
		}
	} else {
		if (!skip_7bit_string(buf, &cur, file_sz, 256)) {
			return false;
		}
	}

	ut64 deps_off = 0, deps_sz = 0, rc_off = 0, rc_sz = 0, flags = 0;
	// Bundle v2+ includes 40 bytes of deps.json/runtimeconfig.json locations + flags
	if (maj >= 2) {
		if (file_sz - cur < 40 ||
			!rz_buf_read_le64_at(buf, cur, &deps_off) ||
			!rz_buf_read_le64_at(buf, cur + 8, &deps_sz) ||
			!rz_buf_read_le64_at(buf, cur + 16, &rc_off) ||
			!rz_buf_read_le64_at(buf, cur + 24, &rc_sz) ||
			!rz_buf_read_le64_at(buf, cur + 32, &flags)) {
			free(bundle_id);
			return false;
		}
		cur += 40;
	}

	DotNetAppHostBundle *bundle = NULL;
	if (out) {
		bundle = RZ_NEW0(DotNetAppHostBundle);
		if (!bundle) {
			free(bundle_id);
			return false;
		}
		bundle->entries = rz_pvector_new((RzPVectorFree)bundle_entry_free);
		if (!bundle->entries) {
			free(bundle_id);
			rz_bin_dotnet_apphost_free(bundle);
			return false;
		}
		bundle->header_offset = hdr_off;
		bundle->major_version = maj;
		bundle->minor_version = minv;
		bundle->file_count = (ut32)fcount;
		bundle->deps_json_offset = deps_off;
		bundle->deps_json_size = deps_sz;
		bundle->runtimeconfig_offset = rc_off;
		bundle->runtimeconfig_size = rc_sz;
		bundle->flags = flags;
		bundle->bundle_id = bundle_id;
	}

	ut32 valid_entries = 0;
	for (ut32 i = 0; i < (ut32)fcount; i++) {
		st64 e_off = 0, e_sz = 0, e_csz = 0;
		ut8 e_type = 0;
		if (file_sz - cur < 16 ||
			!rz_buf_read_le64_at(buf, cur, (ut64 *)&e_off) ||
			!rz_buf_read_le64_at(buf, cur + 8, (ut64 *)&e_sz)) {
			goto fail;
		}
		cur += 16;
		if (maj >= 6) {
			if (file_sz - cur < 8 || !rz_buf_read_le64_at(buf, cur, (ut64 *)&e_csz)) {
				goto fail;
			}
			cur += 8;
		}
		if (cur >= file_sz || !rz_buf_read8_at(buf, cur, &e_type) || e_type > DOTNET_BUNDLE_FILE_SYMBOLS) {
			goto fail;
		}
		cur++;
		char *rel_path = NULL;
		if (out) {
			rel_path = read_7bit_string(buf, &cur, file_sz, DOTNET_APPHOST_MAX_PATH_LEN);
			if (!rel_path) {
				goto fail;
			}
		} else {
			if (!skip_7bit_string(buf, &cur, file_sz, DOTNET_APPHOST_MAX_PATH_LEN)) {
				goto fail;
			}
		}
		if (e_off < 0 || e_sz < 0 || e_csz < 0) {
			free(rel_path);
			continue;
		}
		ut64 stored_sz = e_csz > 0 ? (ut64)e_csz : (ut64)e_sz;
		if ((ut64)e_off > file_sz || stored_sz > file_sz - (ut64)e_off) {
			free(rel_path);
			continue;
		}
		if (!out) {
			valid_entries++;
			continue;
		}

		DotNetBundleEntry *ent = RZ_NEW0(DotNetBundleEntry);
		if (!ent) {
			free(rel_path);
			goto fail;
		}
		ent->offset = (ut64)e_off;
		ent->size = (ut64)e_sz;
		ent->compressed_size = (ut64)e_csz;
		ent->type = e_type;
		ent->relative_path = rel_path;
		if (!rz_pvector_push(bundle->entries, ent)) {
			bundle_entry_free(ent);
			goto fail;
		}
	}

	if (!out) {
		return valid_entries > 0;
	}
	if (rz_pvector_empty(bundle->entries)) {
		goto fail;
	}
	*out = bundle;
	return true;

fail:
	rz_bin_dotnet_apphost_free(bundle);
	return false;
}

static bool scan_bundle(RzBuffer *buf, DotNetAppHostBundle **out) {
	if (out) {
		*out = NULL;
	}
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || file_sz < 40) {
		return false;
	}
	if (!apphost_pe_may_have_bundle(buf, file_sz)) {
		return false;
	}
	ut8 sig[32];
	apphost_decode_sig(sig);
	ut64 scan_limit = RZ_MIN(file_sz, (ut64)DOTNET_APPHOST_MAX_SCAN_BYTES);
	size_t chunk_cap = (size_t)RZ_MIN(scan_limit, (ut64)(DOTNET_APPHOST_CHUNK_SIZE + 39));
	ut8 *chunk = malloc(chunk_cap);
	if (!chunk) {
		return false;
	}

	bool found = false;
	ut64 pos = 0;
	while (pos < scan_limit) {
		size_t to_read = (size_t)RZ_MIN(scan_limit - pos, (ut64)chunk_cap);
		st64 nr = rz_buf_read_at(buf, pos, chunk, to_read);
		if (nr < 40) {
			break;
		}
		size_t i = 8;
		while (i + 32 <= (size_t)nr) {
			const ut8 *hit = memchr(chunk + i, sig[0], (size_t)nr - 31 - i);
			if (!hit) {
				break;
			}
			i = (size_t)(hit - chunk);
			if (!memcmp(hit, sig, 32)) {
				ut64 candidate = rz_read_le64(chunk + i - 8);
				if (parse_bundle_at(buf, candidate, file_sz, out)) {
					found = true;
					break;
				}
			}
			i++;
		}
		if (found || (ut64)nr >= scan_limit - pos) {
			break;
		}
		ut64 step = (ut64)nr - 39;
		if (scan_limit - pos <= step) {
			break;
		}
		pos += step;
	}
	free(chunk);
	return found;
}

RZ_IPI bool rz_bin_dotnet_apphost_check_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, false);
	return scan_bundle(buf, NULL);
}

RZ_IPI RZ_OWN DotNetAppHostBundle *rz_bin_dotnet_apphost_new_from_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, NULL);
	DotNetAppHostBundle *bundle = NULL;
	if (!scan_bundle(buf, &bundle)) {
		return NULL;
	}
	return bundle;
}

#if HAVE_ZLIB
static bool apphost_inflate_bounded(const ut8 *src, size_t src_len, int wbits,
	size_t max_out, RZ_OUT ut8 **out_buf, RZ_OUT size_t *out_len) {
	*out_buf = NULL;
	*out_len = 0;
	if (!src || src_len == 0 || src_len > INT_MAX) {
		return false;
	}
	z_stream stream;
	memset(&stream, 0, sizeof(stream));
	stream.next_in = (Bytef *)src;
	stream.avail_in = (uInt)src_len;
	if (inflateInit2(&stream, wbits) != Z_OK) {
		return false;
	}

	ut8 *dst = NULL;
	size_t cap = 0;
	if (max_out > 0) {
		cap = RZ_MIN(RZ_MAX(src_len * 2, (size_t)4096), max_out);
		dst = malloc(cap);
		if (!dst) {
			inflateEnd(&stream);
			return false;
		}
	}

	size_t total = 0;
	int err = Z_OK;
	while (err != Z_STREAM_END) {
		if (total == cap) {
			if (cap >= max_out) {
				ut8 probe = 0;
				stream.next_out = &probe;
				stream.avail_out = 1;
				err = inflate(&stream, Z_NO_FLUSH);
				if (err == Z_STREAM_END && stream.avail_out == 1) {
					break;
				}
				goto fail;
			}
			size_t new_cap = cap > max_out / 2 ? max_out : cap * 2;
			ut8 *grown = realloc(dst, new_cap);
			if (!grown) {
				goto fail;
			}
			dst = grown;
			cap = new_cap;
		}
		stream.next_out = dst + total;
		stream.avail_out = (uInt)(cap - total);
		uInt avail_before = stream.avail_out;
		uInt in_before = stream.avail_in;
		err = inflate(&stream, Z_NO_FLUSH);
		total += (size_t)(avail_before - stream.avail_out);
		if (err != Z_OK && err != Z_STREAM_END) {
			goto fail;
		}
		if (err == Z_OK && stream.avail_in == in_before && stream.avail_out == avail_before) {
			goto fail;
		}
	}

	inflateEnd(&stream);
	*out_buf = dst;
	*out_len = total;
	return true;

fail:
	inflateEnd(&stream);
	free(dst);
	return false;
}
#endif

RZ_IPI RZ_OWN RzBuffer *rz_bin_dotnet_apphost_extract_entry(RZ_NONNULL RzBuffer *buf, RZ_NONNULL const DotNetBundleEntry *entry, ut64 max_extract_bytes) {
	rz_return_val_if_fail(buf && entry, NULL);
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX) {
		return NULL;
	}
	if (entry->size > max_extract_bytes || entry->size > DOTNET_APPHOST_MAX_EXTRACT_BYTES) {
		return NULL;
	}
	if (entry->compressed_size == 0) {
		if (entry->offset > file_sz || entry->size > file_sz - entry->offset) {
			return NULL;
		}
		return rz_buf_new_slice(buf, entry->offset, entry->size);
	}

	if (entry->compressed_size > DOTNET_APPHOST_MAX_EXTRACT_BYTES ||
		entry->offset > file_sz ||
		entry->compressed_size > file_sz - entry->offset) {
		return NULL;
	}

#if HAVE_ZLIB
	ut8 *comp = malloc((size_t)entry->compressed_size);
	if (!comp) {
		return NULL;
	}
	if (rz_buf_read_at(buf, entry->offset, comp, entry->compressed_size) != (st64)entry->compressed_size) {
		free(comp);
		return NULL;
	}

	size_t max_out = (size_t)RZ_MIN(entry->size, max_extract_bytes);
	size_t plain_len = 0;
	ut8 *plain = NULL;
	bool ok = false;
	bool looks_wrapped = entry->compressed_size >= 2 &&
		((comp[0] == 0x1fU && comp[1] == 0x8bU) ||
			((comp[0] & 0x0fU) == 8U && ((((ut16)comp[0] << 8) | comp[1]) % 31U) == 0U));
	if (looks_wrapped) {
		ok = apphost_inflate_bounded(comp, (size_t)entry->compressed_size, MAX_WBITS + 32, max_out, &plain, &plain_len);
	}
	if (!ok) {
		// .NET 6+ single-file compression uses raw deflate (RFC 1951)
		ok = apphost_inflate_bounded(comp, (size_t)entry->compressed_size, -MAX_WBITS, max_out, &plain, &plain_len);
	}
	if (!ok && !looks_wrapped) {
		ok = apphost_inflate_bounded(comp, (size_t)entry->compressed_size, MAX_WBITS + 32, max_out, &plain, &plain_len);
	}
	free(comp);
	if (!ok || (ut64)plain_len != entry->size) {
		free(plain);
		return NULL;
	}
	if (plain_len == 0) {
		free(plain);
		return rz_buf_new_with_bytes(NULL, 0);
	}
	RzBuffer *out = rz_buf_new_with_pointers(plain, (ut64)plain_len, true);
	if (!out) {
		free(plain);
		return NULL;
	}
	return out;
#else
	return NULL;
#endif
}
