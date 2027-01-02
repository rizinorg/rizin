// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util/rz_json.h>
#if HAVE_ZLIB
#include <zlib.h>
#endif
#include "i/private.h"

#define RUST_SCAN_CHUNK_SZ           65536
#define RUST_SCAN_OVERLAP            64
#define RUST_MAX_COMMENT_SIZE        (256 * 1024)
#define RUST_MAX_RODATA_SCAN_SIZE    (4 * 1024 * 1024)
#define RUST_COMMIT_HASH_LEN         40
#define RUST_MAX_VERSION_LEN         128
#define RUST_AUDITABLE_MAX_RAW_SIZE  (4 * 1024 * 1024)
#define RUST_AUDITABLE_MAX_JSON_SIZE (16 * 1024 * 1024)

#if HAVE_ZLIB
static RZ_OWN char *rust_inflate_bounded_str(const ut8 *src, size_t src_len, size_t max_out) {
	if (!src || src_len == 0 || src_len > INT_MAX || max_out == 0) {
		return NULL;
	}
	z_stream stream;
	memset(&stream, 0, sizeof(stream));
	stream.next_in = (Bytef *)src;
	stream.avail_in = (uInt)src_len;
	if (inflateInit2(&stream, MAX_WBITS + 32) != Z_OK) {
		return NULL;
	}

	size_t cap = RZ_MIN(RZ_MAX(src_len * 2, (size_t)4096), max_out);
	ut8 *dst = malloc(cap + 1);
	if (!dst) {
		inflateEnd(&stream);
		return NULL;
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
			ut8 *grown = realloc(dst, new_cap + 1);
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
	if (total == 0) {
		free(dst);
		return NULL;
	}
	dst[total] = '\0';
	return (char *)dst;

fail:
	inflateEnd(&stream);
	free(dst);
	return NULL;
}
#endif

/**
 * \brief Frees an \ref RzBinRustCrate entry.
 * \param crate Entry to free (NULL-safe)
 */
RZ_API void rz_bin_rust_crate_free(RZ_NULLABLE RzBinRustCrate *crate) {
	if (!crate) {
		return;
	}
	free(crate->name);
	free(crate->version);
	free(crate->source);
	free(crate->kind);
	free(crate);
}

static int compare_rust_crate(const RzBinRustCrate *a, const RzBinRustCrate *b, void *user) {
	(void)user;
	int c = strcmp(a->name, b->name);
	if (c != 0) {
		return c;
	}
	return strcmp(rz_str_get(a->version), rz_str_get(b->version));
}

static bool is_lower_hex_str(const ut8 *p, size_t len) {
	for (size_t i = 0; i < len; i++) {
		ut8 c = p[i];
		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
			return false;
		}
	}
	return true;
}

static bool is_rust_auditable_section_name(const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return false;
	}
	return RZ_STR_EQ(name, ".dep-v0") || rz_str_endswith(name, ".__dep_v0") || RZ_STR_EQ(name, "__dep_v0");
}

static bool is_rust_rodata_section_name(const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return false;
	}
	return RZ_STR_EQ(name, ".rdata") || RZ_STR_EQ(name, ".rodata") ||
		rz_str_endswith(name, ".__const") || rz_str_endswith(name, ".__cstring") ||
		RZ_STR_EQ(name, "__const") || RZ_STR_EQ(name, "__cstring");
}

static RZ_OWN char *scan_buf_for_rustc_version(const ut8 *buf, size_t len) {
	static const char marker[] = "rustc version ";
	const size_t mlen = sizeof(marker) - 1;
	if (len < mlen + 3) {
		return NULL;
	}
	for (size_t i = 0; i + mlen < len; i++) {
		if (memcmp(buf + i, marker, mlen) != 0) {
			continue;
		}
		size_t end = i + mlen;
		while (end < len && end - i < RUST_MAX_VERSION_LEN &&
			buf[end] >= 0x20 && buf[end] < 0x7f) {
			end++;
		}
		if (end > i + mlen && buf[i + mlen] >= '0' && buf[i + mlen] <= '9') {
			return rz_str_ndup((const char *)(buf + i), end - i);
		}
	}
	return NULL;
}

static bool rust_section_buf_range(RZ_NONNULL const RzBinFile *bf, RZ_NONNULL const RzBinSection *sec,
	ut64 buf_size, RZ_NONNULL RZ_OUT ut64 *out_off, RZ_NONNULL RZ_OUT ut64 *out_len) {
	ut64 loadaddr = bf->o->opts.loadaddr;
	if (buf_size == UT64_MAX || sec->paddr < loadaddr) {
		return false;
	}
	ut64 buf_off = sec->paddr - loadaddr;
	if (buf_off >= buf_size) {
		return false;
	}
	*out_off = buf_off;
	*out_len = RZ_MIN(sec->size, buf_size - buf_off);
	return true;
}

static RZ_OWN char *scan_section_for_rustc_commit(RzBinFile *bf, const RzBinSection *sec, ut64 buf_size, ut64 max_scan, ut64 *scanned_out) {
	ut64 cur = 0;
	ut64 avail_sec = 0;
	if (!sec || max_scan == 0 || sec->size > RUST_MAX_RODATA_SCAN_SIZE ||
		!rust_section_buf_range(bf, sec, buf_size, &cur, &avail_sec) ||
		avail_sec < 7 + RUST_COMMIT_HASH_LEN + 1) {
		return NULL;
	}
	avail_sec = RZ_MIN(avail_sec, max_scan);
	if (avail_sec < 7 + RUST_COMMIT_HASH_LEN + 1) {
		return NULL;
	}
	if (scanned_out) {
		*scanned_out = avail_sec;
	}
	ut8 *buf = malloc(RUST_SCAN_CHUNK_SZ);
	if (!buf) {
		return NULL;
	}
	ut64 end = cur + avail_sec;
	char *result = NULL;
	while (cur < end && !result) {
		size_t to_read = (size_t)RZ_MIN(end - cur, (ut64)RUST_SCAN_CHUNK_SZ);
		st64 nr = rz_buf_read_at(bf->buf, cur, buf, to_read);
		if (nr < 7 + RUST_COMMIT_HASH_LEN + 1) {
			break;
		}
		size_t avail = (size_t)nr;
		for (size_t i = 0; i + 7 + RUST_COMMIT_HASH_LEN + 1 <= avail; i++) {
			bool is_unix = buf[i] == '/' && memcmp(buf + i, "/rustc/", 7) == 0;
			bool is_win = !is_unix && buf[i] == '\\' && memcmp(buf + i, "\\rustc\\", 7) == 0;
			if (!is_unix && !is_win) {
				continue;
			}
			const ut8 *hash = buf + i + 7;
			ut8 term = hash[RUST_COMMIT_HASH_LEN];
			if ((term == '/' || term == '\\') && is_lower_hex_str(hash, RUST_COMMIT_HASH_LEN)) {
				char hex[RUST_COMMIT_HASH_LEN + 1];
				memcpy(hex, hash, RUST_COMMIT_HASH_LEN);
				hex[RUST_COMMIT_HASH_LEN] = '\0';
				result = rz_str_newf("rustc (commit %s)", hex);
				break;
			}
		}
		if (cur + avail >= end) {
			break;
		}
		cur += avail > RUST_SCAN_OVERLAP ? avail - RUST_SCAN_OVERLAP : avail;
	}
	free(buf);
	return result;
}

/**
 * \brief Detects the `rustc` compiler version, commit hash, or `cargo-auditable` marker for a binary.
 * \param bf RzBinFile to inspect
 * \return Owned compiler string (e.g. `rustc version 1.91.0 (...)` or `rustc (commit <sha1>)`), or NULL
 */
RZ_IPI RZ_OWN char *rz_bin_file_rust_compiler(RZ_NONNULL RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->buf, NULL);
	const char *plugname = bf->o->plugin ? bf->o->plugin->name : NULL;
	if (!plugname || (strcmp(plugname, "pe") && strcmp(plugname, "pe64") && strcmp(plugname, "elf") && strcmp(plugname, "elf64") && strcmp(plugname, "mach0") && strcmp(plugname, "mach064"))) {
		return NULL;
	}

	ut64 buf_size = rz_buf_size(bf->buf);
	if (!buf_size || buf_size == UT64_MAX) {
		return NULL;
	}

	const RzPVector *sections = rz_bin_object_get_sections_all(bf->o);
	if (!sections) {
		return NULL;
	}

	char *compiler = NULL;
	bool has_auditable = false;
	void **it;

	// 1. Prefer exact `rustc version ...` from ELF `.comment`.
	rz_pvector_foreach (sections, it) {
		const RzBinSection *sec = *it;
		if (!sec || sec->is_segment || !sec->name) {
			continue;
		}
		if (is_rust_auditable_section_name(sec->name)) {
			has_auditable = true;
		}
		if (!compiler && RZ_STR_EQ(sec->name, ".comment") && sec->size > 0 && sec->size <= RUST_MAX_COMMENT_SIZE) {
			ut64 buf_off = 0;
			ut64 read_sz = 0;
			if (rust_section_buf_range(bf, sec, buf_size, &buf_off, &read_sz) && read_sz > 0) {
				ut8 *buf = malloc((size_t)read_sz);
				if (buf) {
					st64 nr = rz_buf_read_at(bf->buf, buf_off, buf, (size_t)read_sz);
					if (nr > 0) {
						compiler = scan_buf_for_rustc_version(buf, (size_t)nr);
					}
					free(buf);
				}
			}
		}
	}

	// 2. Fallback to `/rustc/<40-hex-commit>/` embedded in read-only data sections.
	if (!compiler) {
		ut64 total_scanned = 0;
		rz_pvector_foreach (sections, it) {
			if (total_scanned >= RUST_MAX_RODATA_SCAN_SIZE) {
				break;
			}
			const RzBinSection *sec = *it;
			if (!sec || sec->is_segment || !is_rust_rodata_section_name(sec->name)) {
				continue;
			}
			ut64 sec_scanned = 0;
			compiler = scan_section_for_rustc_commit(bf, sec, buf_size,
				RUST_MAX_RODATA_SCAN_SIZE - total_scanned, &sec_scanned);
			total_scanned += sec_scanned;
			if (compiler) {
				break;
			}
		}
	}

	if (!compiler && has_auditable) {
		RzPVector *crates = rz_bin_file_rust_auditable_deps(bf);
		if (crates && !rz_pvector_empty(crates)) {
			compiler = rz_str_dup("rustc (cargo-auditable)");
		}
		rz_pvector_free(crates);
	}

	return compiler;
}

/**
 * \brief Parses a decompressed `cargo-auditable` `.dep-v0` JSON manifest into crate entries.
 * \param json_str NUL-terminated JSON string with a top-level `"packages"` array
 * \return Owned sorted RzPVector of \ref RzBinRustCrate*, or NULL on parse failure
 */
RZ_API RZ_OWN RzPVector /*<RzBinRustCrate *>*/ *rz_bin_rust_parse_auditable_json(RZ_NONNULL const char *json_str) {
	rz_return_val_if_fail(json_str, NULL);
	char *mut = rz_str_dup(json_str);
	if (!mut) {
		return NULL;
	}
	RzJson *root = rz_json_parse(mut);
	if (!root || root->type != RZ_JSON_OBJECT) {
		rz_json_free(root);
		free(mut);
		return NULL;
	}
	const RzJson *packages = rz_json_get(root, "packages");
	if (!packages || packages->type != RZ_JSON_ARRAY) {
		rz_json_free(root);
		free(mut);
		return NULL;
	}
	RzPVector *crates = rz_pvector_new((RzPVectorFree)rz_bin_rust_crate_free);
	if (!crates) {
		rz_json_free(root);
		free(mut);
		return NULL;
	}
	for (const RzJson *pkg = packages->children.first; pkg; pkg = pkg->next) {
		if (pkg->type != RZ_JSON_OBJECT) {
			continue;
		}
		const RzJson *jname = rz_json_get(pkg, "name");
		const RzJson *jver = rz_json_get(pkg, "version");
		if (!jname || jname->type != RZ_JSON_STRING || RZ_STR_ISEMPTY(jname->str_value)) {
			continue;
		}
		RzBinRustCrate *crate = RZ_NEW0(RzBinRustCrate);
		if (!crate) {
			goto fail;
		}
		crate->name = rz_str_dup(jname->str_value);
		if (!crate->name) {
			rz_bin_rust_crate_free(crate);
			goto fail;
		}
		if (jver && jver->type == RZ_JSON_STRING && RZ_STR_ISNOTEMPTY(jver->str_value)) {
			crate->version = rz_str_dup(jver->str_value);
			if (!crate->version) {
				rz_bin_rust_crate_free(crate);
				goto fail;
			}
		}
		const RzJson *jsrc = rz_json_get(pkg, "source");
		if (jsrc && jsrc->type == RZ_JSON_STRING && RZ_STR_ISNOTEMPTY(jsrc->str_value)) {
			crate->source = rz_str_dup(jsrc->str_value);
			if (!crate->source) {
				rz_bin_rust_crate_free(crate);
				goto fail;
			}
		}
		const RzJson *jkind = rz_json_get(pkg, "kind");
		if (jkind && jkind->type == RZ_JSON_STRING && RZ_STR_ISNOTEMPTY(jkind->str_value)) {
			crate->kind = rz_str_dup(jkind->str_value);
			if (!crate->kind) {
				rz_bin_rust_crate_free(crate);
				goto fail;
			}
		}
		if (!rz_pvector_push(crates, crate)) {
			rz_bin_rust_crate_free(crate);
			goto fail;
		}
	}
	rz_json_free(root);
	free(mut);
	rz_pvector_sort(crates, (RzPVectorComparator)compare_rust_crate, NULL);
	return crates;

fail:
	rz_pvector_free(crates);
	rz_json_free(root);
	free(mut);
	return NULL;
}

/**
 * \brief Extracts and parses the zlib-compressed `cargo-auditable` `.dep-v0` crate manifest from a binary.
 * \param bf RzBinFile containing a `.dep-v0` (ELF/PE) or `__DATA,__dep_v0` (Mach-O) section
 * \return Owned sorted RzPVector of \ref RzBinRustCrate*, or NULL if no valid `.dep-v0` section exists
 */
RZ_API RZ_OWN RzPVector /*<RzBinRustCrate *>*/ *rz_bin_file_rust_auditable_deps(RZ_NONNULL RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->buf, NULL);
	ut64 buf_size = rz_buf_size(bf->buf);
	if (!buf_size || buf_size == UT64_MAX) {
		return NULL;
	}
	const RzPVector *sections = rz_bin_object_get_sections_all(bf->o);
	if (!sections) {
		return NULL;
	}
	ut64 buf_off = UT64_MAX;
	ut64 raw_sz = 0;
	void **it;
	rz_pvector_foreach (sections, it) {
		const RzBinSection *sec = *it;
		if (!sec || sec->is_segment || !is_rust_auditable_section_name(sec->name)) {
			continue;
		}
		if (sec->size > 0 && sec->size <= RUST_AUDITABLE_MAX_RAW_SIZE) {
			ut64 sec_off = 0;
			ut64 avail = 0;
			if (rust_section_buf_range(bf, sec, buf_size, &sec_off, &avail) && avail >= 2) {
				buf_off = sec_off;
				raw_sz = sec->vsize > 0 ? RZ_MIN(avail, sec->vsize) : avail;
				break;
			}
		}
	}
	if (buf_off == UT64_MAX || raw_sz < 2) {
		return NULL;
	}

	ut8 *compressed = malloc((size_t)raw_sz);
	if (!compressed) {
		return NULL;
	}
	st64 nr = rz_buf_read_at(bf->buf, buf_off, compressed, (size_t)raw_sz);
	if (nr < 2) {
		free(compressed);
		return NULL;
	}
#if HAVE_ZLIB
	char *json_str = rust_inflate_bounded_str(compressed, (size_t)nr, RUST_AUDITABLE_MAX_JSON_SIZE);
	free(compressed);
	if (!json_str) {
		return NULL;
	}
	RzPVector *crates = rz_bin_rust_parse_auditable_json(json_str);
	free(json_str);
	return crates;
#else
	free(compressed);
	return NULL;
#endif
}

/**
 * \brief Appends parsed `cargo-auditable` crate metadata under `cargo_auditable` in `o->structured_data`.
 *
 * Only modifies `o->structured_data` when a non-empty `.dep-v0` / `__dep_v0` crate list is present,
 * leaving non-auditable binaries untouched across ELF, PE, and Mach-O.
 *
 * \param bf RzBinFile to inspect
 * \param o RzBinObject receiving the `cargo_auditable` structured data array
 */
RZ_IPI void rz_bin_file_append_rust_auditable_structure(RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzBinObject *o) {
	rz_return_if_fail(bf && o);
	if (!o->structured_data) {
		return;
	}
	RzPVector *crates = rz_bin_file_rust_auditable_deps(bf);
	if (!crates || rz_pvector_empty(crates)) {
		rz_pvector_free(crates);
		return;
	}
	RzStructuredData *arr = rz_structured_data_map_add_array(o->structured_data, "cargo_auditable");
	if (!arr) {
		rz_pvector_free(crates);
		return;
	}
	void **it;
	rz_pvector_foreach (crates, it) {
		const RzBinRustCrate *crate = *it;
		RzStructuredData *entry = rz_structured_data_array_add_map(arr);
		if (!entry) {
			break;
		}
		rz_structured_data_map_add_string(entry, "name", crate->name);
		if (crate->version) {
			rz_structured_data_map_add_string(entry, "version", crate->version);
		}
		if (crate->source) {
			rz_structured_data_map_add_string(entry, "source", crate->source);
		}
		if (crate->kind) {
			rz_structured_data_map_add_string(entry, "kind", crate->kind);
		}
	}
	rz_pvector_free(crates);
}
