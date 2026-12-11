// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_endian.h>
#include <rz_util/rz_utf8.h>

#define RUST_MAX_STRING_SIZE    4096
#define RUST_MIN_DATA_STR_LEN   4
#define RUST_MIN_UNRELOC_LEN    6
#define RUST_MAX_PANIC_PATH_LEN 512
#define RUST_MAX_PANIC_LINE     500000
#define RUST_MAX_PANIC_COL      4096
#define RUST_SCAN_CHUNK_SZ      65536

typedef struct {
	ut64 start;
	ut64 end;
} RustMemRange;

typedef struct {
	RzCore *core;
	RzBinObject *obj;
	RzVector /*<RustMemRange>*/ data_ranges;
	RzSetU *seen_strings;
	RzSetU *seen_loc_xrefs;
	RzCoreRustInfo *info;
	ut32 word_size;
	ut32 bits;
	bool big_endian;
	bool has_relocs;
	bool is_pe;
	ut64 pe_baddr;
	char *raw_buf;
	char *flag_buf;
	size_t buf_cap;
} RustRecoverCtx;

static void rust_panic_loc_free(RzCoreRustPanicLoc *loc) {
	if (!loc) {
		return;
	}
	free(loc->file);
	free(loc->crate_name);
	free(loc);
}

/**
 * \brief Frees an \ref RzCoreRustInfo structure and all owned collections.
 * \param info Structure to free (NULL-safe)
 */
RZ_API void rz_core_rust_info_free(RZ_NULLABLE RzCoreRustInfo *info) {
	if (!info) {
		return;
	}
	rz_pvector_free(info->panic_locs);
	rz_pvector_free(info->crates);
	rz_pvector_free(info->user_files);
	rz_pvector_free(info->source_files);
	free(info);
}

static int compare_str_ptr(const void *a, const void *b, void *user) {
	return strcmp((const char *)a, (const char *)b);
}

static int reloc_vaddr_cmp(ut64 ref, RzBinReloc *reloc) {
	return RZ_NUM_CMP(ref, reloc->vaddr);
}

static bool range_contains(const RzVector /*<RustMemRange>*/ *ranges, ut64 addr, ut64 len);

static bool detect_data_relocs(const RustRecoverCtx *ctx) {
	if (!ctx->obj || !ctx->obj->relocs || !ctx->obj->relocs->relocs_count) {
		return false;
	}
	RzBinRelocStorage *storage = ctx->obj->relocs;
	for (size_t i = 0; i < storage->relocs_count; i++) {
		RzBinReloc *rel = storage->relocs[i];
		if (!rel || (ctx->is_pe && rel->type == 0)) {
			continue;
		}
		ut64 va;
		if (ctx->is_pe) {
			if (ctx->pe_baddr == UT64_MAX || rel->vaddr > UT64_MAX - ctx->pe_baddr) {
				continue;
			}
			va = ctx->pe_baddr + rel->vaddr;
		} else {
			va = rz_bin_object_addr_with_base(ctx->obj, rel->vaddr);
		}
		if (range_contains(&ctx->data_ranges, va, 1)) {
			return true;
		}
	}
	return false;
}

static bool rust_addr_has_reloc(const RustRecoverCtx *ctx, ut64 addr) {
	if (!ctx->has_relocs) {
		return false;
	}
	ut64 query;
	if (ctx->is_pe) {
		if (ctx->pe_baddr == UT64_MAX || addr < ctx->pe_baddr) {
			return false;
		}
		query = addr - ctx->pe_baddr;
	} else {
		query = addr - ctx->obj->baddr_shift;
	}
	RzBinRelocStorage *storage = ctx->obj->relocs;
	size_t idx = 0;
	rz_array_lower_bound(storage->relocs, storage->relocs_count, query, idx, reloc_vaddr_cmp);
	for (; idx < storage->relocs_count && storage->relocs[idx]->vaddr == query; idx++) {
		if (ctx->is_pe && storage->relocs[idx]->type == 0) {
			continue;
		}
		return true;
	}
	return false;
}

static bool section_is_named_rodata(const RzBinSection *sec) {
	if (!sec || sec->is_segment || !sec->name || !sec->vsize) {
		return false;
	}
	return strstr(sec->name, "rodata") ||
		strstr(sec->name, "rdata") ||
		RZ_STR_EQ(sec->name, ".data.rel.ro") ||
		RZ_STR_EQ(sec->name, ".data.rel.ro.local") ||
		rz_str_endswith(sec->name, "__const") ||
		rz_str_endswith(sec->name, "__cstring");
}

static bool section_is_rust_data_candidate(const RzBinSection *sec, bool allow_fallback) {
	if (!sec || sec->is_segment || !sec->size || !sec->vsize ||
		!(sec->perm & RZ_PERM_R) || (sec->perm & RZ_PERM_X)) {
		return false;
	}
	if (section_is_named_rodata(sec) ||
		(sec->name && (RZ_STR_EQ(sec->name, ".data") || rz_str_endswith(sec->name, "__data")))) {
		return true;
	}
	if (!allow_fallback) {
		return false;
	}
	if (sec->name && (RZ_STR_EQ(sec->name, ".rsrc") || RZ_STR_EQ(sec->name, ".reloc") || RZ_STR_EQ(sec->name, ".pdata") || RZ_STR_EQ(sec->name, ".idata") || RZ_STR_EQ(sec->name, ".tls") || RZ_STR_EQ(sec->name, ".eh_frame") || RZ_STR_EQ(sec->name, ".symtab") || RZ_STR_EQ(sec->name, ".strtab") || RZ_STR_EQ(sec->name, ".shstrtab") || rz_str_startswith(sec->name, ".debug"))) {
		return false;
	}
	return true;
}

static void collect_memory_ranges(RustRecoverCtx *ctx) {
	const RzPVector *sections = rz_bin_object_get_sections_all(ctx->obj);
	if (!sections) {
		return;
	}
	bool has_named = false;
	void **it;
	rz_pvector_foreach (sections, it) {
		if (section_is_named_rodata(*it)) {
			has_named = true;
			break;
		}
	}
	rz_pvector_foreach (sections, it) {
		RzBinSection *sec = *it;
		if (!sec || sec->is_segment || !sec->vsize) {
			continue;
		}
		ut64 start = rz_bin_object_addr_with_base(ctx->obj, sec->vaddr);
		if (sec->vsize > UT64_MAX - start) {
			continue;
		}
		ut64 end = start + sec->vsize;
		if (section_is_rust_data_candidate(sec, !has_named)) {
			RustMemRange r = { .start = start, .end = end };
			rz_vector_push(&ctx->data_ranges, &r);
		}
	}
}

static bool range_contains(const RzVector /*<RustMemRange>*/ *ranges, ut64 addr, ut64 len) {
	if (!addr || addr == UT64_MAX || len > UT64_MAX - addr) {
		return false;
	}
	ut64 end = addr + len;
	RustMemRange *r;
	rz_vector_foreach (ranges, r) {
		if (addr >= r->start && end <= r->end) {
			return true;
		}
	}
	return false;
}

static bool ensure_str_buf(RustRecoverCtx *ctx, size_t str_len) {
	size_t req = str_len + 64;
	if (req <= ctx->buf_cap) {
		return true;
	}
	size_t new_cap = RZ_MAX(req, (size_t)512);
	char *nraw = realloc(ctx->raw_buf, new_cap);
	if (!nraw) {
		return false;
	}
	ctx->raw_buf = nraw;
	char *nflag = realloc(ctx->flag_buf, new_cap);
	if (!nflag) {
		return false;
	}
	ctx->flag_buf = nflag;
	ctx->buf_cap = new_cap;
	return true;
}

static bool is_valid_rust_utf8(const ut8 *buf, size_t len, bool strict_unreloc) {
	if (len == 0 || len > RUST_MAX_STRING_SIZE) {
		return false;
	}
	size_t off = 0;
	size_t printable = 0;
	size_t ascii_alnum = 0;
	ut8 first = buf[0];
	bool all_same = true;
	while (off < len) {
		if (buf[off] != first) {
			all_same = false;
		}
		RzCodePoint cp = 0;
		size_t clen = rz_utf8_decode(buf + off, len - off, &cp, true);
		if (clen == 0 || cp == 0) {
			return false;
		}
		if (cp < 0x20) {
			if (cp != '\t' && cp != '\n' && cp != '\r') {
				return false;
			}
		} else if (cp == 0x7f || (cp >= 0x80 && cp <= 0x9f) ||
			(cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff) {
			return false;
		} else {
			if (cp != ' ') {
				printable++;
			}
			if ((cp >= '0' && cp <= '9') || (cp >= 'A' && cp <= 'Z') ||
				(cp >= 'a' && cp <= 'z') || cp == '_' || cp == '/' ||
				cp == '\\' || cp == '.' || cp == ':') {
				ascii_alnum++;
			}
		}
		off += clen;
	}
	if (printable < 2) {
		return false;
	}
	if (strict_unreloc && (all_same || ascii_alnum * 2 < printable)) {
		return false;
	}
	return true;
}

static bool add_or_update_rust_bin_string(RzCore *core, const char *str, ut64 vaddr, ut32 size) {
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf || !bf->o || !bf->o->strings) {
		return false;
	}
	RzBinString *existing = rz_bin_object_get_string_at(bf->o, vaddr, true);
	if (existing && existing->vaddr == vaddr) {
		if (existing->size == size) {
			return true;
		}
		char *dup = rz_str_ndup(str, size);
		if (!dup) {
			return false;
		}
		free(existing->string);
		existing->string = dup;
		existing->length = size;
		existing->size = size;
		existing->type = RZ_STRING_ENC_UTF8;
		return true;
	}

	char *dup = rz_str_ndup(str, size);
	if (!dup) {
		return false;
	}
	RzBinString *bstr = RZ_NEW0(RzBinString);
	if (!bstr) {
		free(dup);
		return false;
	}
	bstr->paddr = rz_io_v2p(core->io, vaddr);
	bstr->vaddr = vaddr;
	bstr->length = size;
	bstr->size = size;
	bstr->string = dup;
	bstr->type = RZ_STRING_ENC_UTF8;
	if (!rz_bin_string_database_add(bf->o->strings, bstr)) {
		rz_bin_string_free(bstr);
		return false;
	}
	return true;
}

static bool register_rust_string(RustRecoverCtx *ctx, ut64 str_addr, ut64 str_size,
	ut64 xref_from, bool strict_unreloc) {
	if (str_size < 2 || str_size > RUST_MAX_STRING_SIZE ||
		!range_contains(&ctx->data_ranges, str_addr, str_size)) {
		return false;
	}

	RzFlagItem *sym_fi = rz_flag_get_by_spaces(ctx->core->flags, str_addr, RZ_FLAGS_FS_SYMBOLS, NULL);
	if (sym_fi && rz_str_startswith(sym_fi->name, "sym.")) {
		return false;
	}

	if (!ensure_str_buf(ctx, (size_t)str_size)) {
		return false;
	}
	int nread = rz_io_nread_at(ctx->core->io, str_addr, (ut8 *)ctx->raw_buf, (int)str_size);
	if (nread < 0 || (ut64)nread != str_size) {
		return false;
	}
	ctx->raw_buf[str_size] = '\0';
	if (!is_valid_rust_utf8((const ut8 *)ctx->raw_buf, (size_t)str_size, strict_unreloc)) {
		return false;
	}

	if (xref_from != UT64_MAX) {
		rz_analysis_xrefs_set(ctx->core->analysis, xref_from, str_addr, RZ_ANALYSIS_XREF_TYPE_STRING);
	}

	if (rz_set_u_contains(ctx->seen_strings, str_addr)) {
		return true;
	}

	if (!add_or_update_rust_bin_string(ctx->core, ctx->raw_buf, str_addr, (ut32)str_size)) {
		return false;
	}

	rz_meta_set_with_subtype(ctx->core->analysis, RZ_META_TYPE_STRING,
		RZ_STRING_ENC_UTF8, str_addr, str_size, ctx->raw_buf);

	size_t flag_len = RZ_MIN((size_t)str_size, (size_t)48);
	memcpy(ctx->flag_buf, "str.", 4);
	memcpy(ctx->flag_buf + 4, ctx->raw_buf, flag_len);
	ctx->flag_buf[4 + flag_len] = '\0';
	rz_name_filter(ctx->flag_buf + 4, (int)flag_len, true);
	if (strlen(ctx->flag_buf) < 5) {
		snprintf(ctx->flag_buf, ctx->buf_cap, "str.rust.%" PFMT64x, str_addr);
	} else {
		RzFlagItem *clash = rz_flag_get(ctx->core->flags, ctx->flag_buf);
		if (clash && clash->offset != str_addr) {
			size_t cur_len = strlen(ctx->flag_buf);
			snprintf(ctx->flag_buf + cur_len, ctx->buf_cap - cur_len, "_%" PFMT64x, str_addr);
		}
	}

	RzFlagItem *old_str = rz_flag_get_by_spaces(ctx->core->flags, str_addr, RZ_FLAGS_FS_STRINGS, NULL);
	if (old_str) {
		rz_flag_unset(ctx->core->flags, old_str);
	}
	rz_flag_space_push(ctx->core->flags, RZ_FLAGS_FS_STRINGS);
	rz_flag_set(ctx->core->flags, ctx->flag_buf, str_addr, (ut32)str_size);
	rz_flag_space_pop(ctx->core->flags);

	rz_set_u_add(ctx->seen_strings, str_addr);
	ctx->info->strings_recovered++;
	ctx->info->data_strings_recovered++;
	return true;
}

static bool is_valid_rust_source_path(const char *path, size_t len) {
	if (len < 4 || len > RUST_MAX_PANIC_PATH_LEN || memcmp(path + len - 3, ".rs", 3)) {
		return false;
	}
	bool has_sep = false;
	for (size_t i = 0; i < len; i++) {
		ut8 c = (ut8)path[i];
		if (c < 0x20 || c >= 0x7f) {
			return false;
		}
		if (c == '"' || c == '*' || c == '?' || c == '<' || c == '>' || c == '|' || c == ';') {
			return false;
		}
		if (c == '/' || c == '\\') {
			has_sep = true;
		}
	}
	if (!has_sep) {
		// Bare filename like "main.rs": require identifier-like characters only.
		for (size_t i = 0; i < len - 3; i++) {
			ut8 c = (ut8)path[i];
			if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				    (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')) {
				return false;
			}
		}
	}
	return true;
}

static bool is_rust_stdlib_path(const char *path) {
	return strstr(path, "/library/core/") || strstr(path, "\\library\\core\\") ||
		strstr(path, "/library/std/") || strstr(path, "\\library\\std\\") ||
		strstr(path, "/library/alloc/") || strstr(path, "\\library\\alloc\\") ||
		strstr(path, "/library/panic_") || strstr(path, "\\library\\panic_") ||
		strstr(path, "/src/libcore/") || strstr(path, "\\src\\libcore\\") ||
		strstr(path, "/src/libstd/") || strstr(path, "\\src\\libstd\\") ||
		strstr(path, "/src/libstd_unicode/") || strstr(path, "\\src\\libstd_unicode\\") ||
		strstr(path, "/src/liballoc/") || strstr(path, "\\src\\liballoc\\") ||
		strstr(path, "/src/libpanic_") || strstr(path, "\\src\\libpanic_") ||
		strstr(path, "/rustc/") || strstr(path, "\\rustc\\") ||
		rz_str_startswith(path, "library/core/") || rz_str_startswith(path, "library\\core\\") ||
		rz_str_startswith(path, "library/std/") || rz_str_startswith(path, "library\\std\\") ||
		rz_str_startswith(path, "library/alloc/") || rz_str_startswith(path, "library\\alloc\\") ||
		rz_str_startswith(path, "library/panic_") || rz_str_startswith(path, "library\\panic_") ||
		rz_str_startswith(path, "src/libcore/") || rz_str_startswith(path, "src\\libcore\\") ||
		rz_str_startswith(path, "src/libstd/") || rz_str_startswith(path, "src\\libstd\\") ||
		rz_str_startswith(path, "src/libstd_unicode/") || rz_str_startswith(path, "src\\libstd_unicode\\") ||
		rz_str_startswith(path, "src/liballoc/") || rz_str_startswith(path, "src\\liballoc\\") ||
		rz_str_startswith(path, "src/libpanic_") || rz_str_startswith(path, "src\\libpanic_") ||
		rz_str_startswith(path, "core/src/") || rz_str_startswith(path, "core\\src\\") ||
		rz_str_startswith(path, "std/src/") || rz_str_startswith(path, "std\\src\\") ||
		rz_str_startswith(path, "alloc/src/") || rz_str_startswith(path, "alloc\\src\\");
}

static RZ_OWN char *extract_cargo_crate_name(const char *path) {
	const char *p = strstr(path, "registry/src/");
	size_t skip_prefix = 13;
	bool skip_index_dir = true;
	if (!p) {
		p = strstr(path, "registry\\src\\");
	}
	if (!p) {
		p = strstr(path, "/cargo/registry/");
		skip_prefix = 16;
		skip_index_dir = true;
	}
	if (!p) {
		p = strstr(path, "\\cargo\\registry\\");
		skip_prefix = 16;
		skip_index_dir = true;
	}
	if (!p) {
		p = strstr(path, "/rust/deps/");
		skip_prefix = 11;
		skip_index_dir = false;
	}
	if (!p) {
		p = strstr(path, "/rust/deps\\");
		skip_prefix = 11;
		skip_index_dir = false;
	}
	if (!p) {
		p = strstr(path, "\\rust\\deps\\");
		skip_prefix = 11;
		skip_index_dir = false;
	}
	if (!p) {
		p = strstr(path, ".cargo/git/checkouts/");
		skip_prefix = 21;
		skip_index_dir = false;
	}
	if (!p) {
		p = strstr(path, ".cargo\\git\\checkouts\\");
		skip_prefix = 21;
		skip_index_dir = false;
	}
	if (!p) {
		return NULL;
	}
	p += skip_prefix;
	if (skip_index_dir) {
		const char *sep = strpbrk(p, "/\\");
		if (!sep || !sep[1]) {
			return NULL;
		}
		p = sep + 1;
	}
	const char *end = strpbrk(p, "/\\");
	size_t clen = end ? (size_t)(end - p) : strlen(p);
	if (clen == 0 || clen > 128) {
		return NULL;
	}
	return rz_str_ndup(p, clen);
}

static void add_unique_string(RzPVector /*<char *>*/ *vec, const char *s) {
	if (RZ_STR_ISEMPTY(s)) {
		return;
	}
	if (rz_pvector_find(vec, s, (RzPVectorComparator)compare_str_ptr, NULL)) {
		return;
	}
	char *dup = rz_str_dup(s);
	if (dup && !rz_pvector_push(vec, dup)) {
		free(dup);
	}
}

static void annotate_panic_location_ref(RustRecoverCtx *ctx, ut64 pc, const RzCoreRustPanicLoc *loc) {
	if (!loc || rz_set_u_contains(ctx->seen_loc_xrefs, pc)) {
		return;
	}
	rz_set_u_add(ctx->seen_loc_xrefs, pc);
	rz_analysis_xrefs_set(ctx->core->analysis, pc, loc->addr, RZ_ANALYSIS_XREF_TYPE_DATA);
	char *comment = rz_str_newf("rust panic: %s:%u:%u", loc->file, loc->line, loc->col);
	if (comment) {
		rz_meta_set_string(ctx->core->analysis, RZ_META_TYPE_COMMENT, pc, comment);
		free(comment);
	}
}

static void recover_rust_panic_locations_and_data_strings(RustRecoverCtx *ctx) {
	ut8 *buf = malloc(RUST_SCAN_CHUNK_SZ);
	if (!buf) {
		return;
	}
	const ut32 loc_size = (ctx->word_size * 2) + 8;
	const ut32 pair_size = ctx->word_size * 2;

	RustMemRange *r;
	rz_vector_foreach (&ctx->data_ranges, r) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 rem = r->start % ctx->word_size;
		if (rem != 0 && r->start > UT64_MAX - (ctx->word_size - rem)) {
			continue;
		}
		ut64 cur = rem ? r->start + (ctx->word_size - rem) : r->start;
		while (cur < r->end && r->end - cur >= pair_size) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			size_t chunk_len = (size_t)RZ_MIN(r->end - cur, (ut64)RUST_SCAN_CHUNK_SZ);
			if (chunk_len < pair_size) {
				break;
			}
			int nread = rz_io_nread_at(ctx->core->io, cur, buf, (int)chunk_len);
			if (nread < (int)pair_size) {
				break;
			}
			size_t avail = (size_t)nread;
			size_t i = 0;
			while (i + pair_size <= avail) {
				if (i > 0 && cur + chunk_len < r->end && i + loc_size > avail) {
					break;
				}
				ut64 entry_va = cur + i;
				ut64 str_ptr = rz_read_ble(buf + i, ctx->big_endian, ctx->bits);
				ut64 str_len = rz_read_ble(buf + i + ctx->word_size, ctx->big_endian, ctx->bits);

				bool reloc_ok = !ctx->has_relocs ||
					(rust_addr_has_reloc(ctx, entry_va) &&
						!rust_addr_has_reloc(ctx, entry_va + ctx->word_size));

				// Check core::panic::Location { file: &str (ptr, len), line: u32, col: u32 }
				if (reloc_ok && i + loc_size <= avail &&
					str_len >= 4 && str_len <= RUST_MAX_PANIC_PATH_LEN &&
					range_contains(&ctx->data_ranges, str_ptr, str_len)) {
					ut32 line = rz_read_ble32(buf + i + pair_size, ctx->big_endian);
					ut32 col = rz_read_ble32(buf + i + pair_size + 4, ctx->big_endian);
					if (line >= 1 && line <= RUST_MAX_PANIC_LINE &&
						col >= 1 && col <= RUST_MAX_PANIC_COL &&
						ensure_str_buf(ctx, (size_t)str_len)) {
						int pr = rz_io_nread_at(ctx->core->io, str_ptr, (ut8 *)ctx->raw_buf, (int)str_len);
						if (pr == (int)str_len) {
							ctx->raw_buf[str_len] = '\0';
							if (is_valid_rust_source_path(ctx->raw_buf, (size_t)str_len)) {
								RzCoreRustPanicLoc *loc = RZ_NEW0(RzCoreRustPanicLoc);
								if (loc) {
									loc->addr = entry_va;
									loc->file_addr = str_ptr;
									loc->file = rz_str_ndup(ctx->raw_buf, (size_t)str_len);
									loc->crate_name = loc->file ? extract_cargo_crate_name(loc->file) : NULL;
									loc->line = line;
									loc->col = col;
									loc->is_user_code = loc->file && !loc->crate_name && !is_rust_stdlib_path(loc->file);
									if (loc->file && rz_pvector_push(ctx->info->panic_locs, loc)) {
										add_unique_string(ctx->info->source_files, loc->file);
										if (loc->crate_name) {
											add_unique_string(ctx->info->crates, loc->crate_name);
										} else if (loc->is_user_code) {
											add_unique_string(ctx->info->user_files, loc->file);
										}
										register_rust_string(ctx, str_ptr, str_len, entry_va, false);
										// Annotate any existing xrefs pointing to this panic::Location.
										RzList *xrefs = rz_analysis_xrefs_get_to(ctx->core->analysis, entry_va);
										if (xrefs) {
											RzListIter *xit;
											RzAnalysisXRef *xr;
											rz_list_foreach (xrefs, xit, xr) {
												annotate_panic_location_ref(ctx, xr->from, loc);
											}
											rz_list_free(xrefs);
										}
										i += loc_size;
										continue;
									}
									rust_panic_loc_free(loc);
								}
							}
						}
					}
				}

				// Static &str slice (ptr, len): e.g., const &str, &[&str], fmt::Arguments pieces
				ut64 min_data_len = ctx->has_relocs ? RUST_MIN_DATA_STR_LEN : RUST_MIN_UNRELOC_LEN;
				if (reloc_ok && str_len >= min_data_len && str_len <= RUST_MAX_STRING_SIZE &&
					range_contains(&ctx->data_ranges, str_ptr, str_len)) {
					if (register_rust_string(ctx, str_ptr, str_len, entry_va, !ctx->has_relocs)) {
						i += pair_size;
						continue;
					}
				}

				i += ctx->word_size;
			}
			if (i == 0) {
				break;
			}
			cur += i;
		}
	}
	free(buf);
}

/**
 * \brief Recovers Rust data-section `&str` literals, `core::panic::Location` entries,
 *        Cargo crates, and user `.rs` source files.
 *
 * \param core RzCore pointer
 * \return Owned \ref RzCoreRustInfo summary, or NULL on error
 */
RZ_API RZ_OWN RzCoreRustInfo *rz_core_analysis_recover_rust_metadata(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core && core->bin && core->io && core->analysis, NULL);

	RzBinObject *obj = rz_bin_cur_object(core->bin);
	if (!obj) {
		return NULL;
	}

	RzCoreRustInfo *info = RZ_NEW0(RzCoreRustInfo);
	if (!info) {
		return NULL;
	}
	info->panic_locs = rz_pvector_new((RzPVectorFree)rust_panic_loc_free);
	info->crates = rz_pvector_new(free);
	info->user_files = rz_pvector_new(free);
	info->source_files = rz_pvector_new(free);
	if (!info->panic_locs || !info->crates || !info->user_files || !info->source_files) {
		rz_core_rust_info_free(info);
		return NULL;
	}

	RustRecoverCtx ctx = { 0 };
	ctx.core = core;
	ctx.obj = obj;
	ctx.info = info;
	ctx.bits = rz_asm_get_bits(core->rasm);
	ctx.word_size = ctx.bits / 8;
	ctx.big_endian = rz_asm_is_big_endian_set(core->rasm);
	ctx.is_pe = obj->info && obj->info->rclass && strstr(obj->info->rclass, "pe");
	ctx.pe_baddr = ctx.is_pe ? rz_bin_get_baddr(core->bin) : UT64_MAX;
	rz_vector_init(&ctx.data_ranges, sizeof(RustMemRange), NULL, NULL);
	ctx.seen_strings = rz_set_u_new();
	ctx.seen_loc_xrefs = rz_set_u_new();

	if ((ctx.word_size != 4 && ctx.word_size != 8) ||
		!ctx.seen_strings || !ctx.seen_loc_xrefs) {
		goto cleanup;
	}

	collect_memory_ranges(&ctx);
	if (rz_vector_empty(&ctx.data_ranges)) {
		goto cleanup;
	}
	ctx.has_relocs = detect_data_relocs(&ctx);

	rz_interrupt_break_push(core->intr, NULL, NULL);
	recover_rust_panic_locations_and_data_strings(&ctx);
	rz_interrupt_break_pop(core->intr);

	rz_pvector_sort(info->crates, (RzPVectorComparator)compare_str_ptr, NULL);
	rz_pvector_sort(info->user_files, (RzPVectorComparator)compare_str_ptr, NULL);
	rz_pvector_sort(info->source_files, (RzPVectorComparator)compare_str_ptr, NULL);

cleanup:
	rz_vector_fini(&ctx.data_ranges);
	rz_set_u_free(ctx.seen_strings);
	rz_set_u_free(ctx.seen_loc_xrefs);
	free(ctx.raw_buf);
	free(ctx.flag_buf);
	return info;
}

/**
 * \brief Recovers Rust strings and metadata and returns the number of registered strings.
 * \param core RzCore pointer
 * \return Number of recovered Rust strings
 */
RZ_API ut32 rz_core_analysis_resolve_rust_strings(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core && core->bin && core->io && core->analysis, 0);
	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	if (!info) {
		return 0;
	}
	ut32 count = info->strings_recovered;
	rz_core_rust_info_free(info);
	return count;
}
