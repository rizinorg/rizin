// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_endian.h>
#include <rz_util/rz_unicode.h>
#include <rz_util/rz_utf8.h>

#define RUST_MAX_STRING_SIZE         4096
#define RUST_MIN_STRING_SIZE         2
#define RUST_MIN_DATA_STR_LEN        4
#define RUST_MIN_UNRELOC_LEN         6
#define RUST_MIN_PRINTABLE_CHARS     2
#define RUST_UNRELOC_ALNUM_RATIO_DIV 2
#define RUST_MAX_PANIC_PATH_LEN      512
#define RUST_MAX_PANIC_LINE          500000
#define RUST_MAX_PANIC_COL           4096
#define RUST_SCAN_CHUNK_SZ           65536
#define RUST_BUF_HEADROOM            64
#define RUST_BUF_MIN_CAP             512
#define RUST_FLAG_STR_PREFIX         "str."
#define RUST_FLAG_STR_PREFIX_LEN     (sizeof(RUST_FLAG_STR_PREFIX) - 1)
#define RUST_FLAG_MAX_NAME_LEN       48
#define RUST_SRC_EXT                 ".rs"
#define RUST_SRC_EXT_LEN             (sizeof(RUST_SRC_EXT) - 1)
#define RUST_MIN_PANIC_PATH_LEN      (RUST_SRC_EXT_LEN + 1)
#define RUST_MAX_CRATE_NAME_LEN      128
#define RUST_SLICE_FIELDS            2
#define RUST_PANIC_COL_OFFSET        sizeof(ut32)
#define RUST_PANIC_LINE_COL_SIZE     (sizeof(ut32) * 2)
#define RUST_BITS_PER_BYTE           8
#define RUST_ASCII_PRINT_MIN         0x20
#define PE_RELOC_TYPE_ABSOLUTE       0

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
	RzSetS *seen_crates;
	RzSetS *seen_user_files;
	RzSetS *seen_source_files;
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

static int compare_str_ptr(const void *a, const void *b, void *user) {
	return strcmp((const char *)a, (const char *)b);
}

static int reloc_vaddr_cmp(ut64 ref, RzBinReloc *reloc) {
	return RZ_NUM_CMP(ref, reloc->vaddr);
}

static bool range_contains(const RzVector /*<RustMemRange>*/ *ranges, ut64 addr, ut64 len) {
	if (!addr || addr == UT64_MAX || UT64_ADD_OVFCHK(addr, len)) {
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

/**
 * \brief Checks whether any non-padding relocation targets a candidate Rust data range.
 */
static bool detect_data_relocs(const RustRecoverCtx *ctx) {
	if (!ctx->obj || !ctx->obj->relocs || !ctx->obj->relocs->relocs_count) {
		return false;
	}
	RzBinRelocStorage *storage = ctx->obj->relocs;
	for (size_t i = 0; i < storage->relocs_count; i++) {
		RzBinReloc *rel = storage->relocs[i];
		if (!rel || (ctx->is_pe && rel->type == PE_RELOC_TYPE_ABSOLUTE)) {
			continue;
		}
		ut64 va;
		if (ctx->is_pe) {
			if (ctx->pe_baddr == UT64_MAX || UT64_ADD_OVFCHK(ctx->pe_baddr, rel->vaddr)) {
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

/**
 * \brief Checks whether \p addr has an active relocation entry in the binary.
 */
static bool rust_addr_has_reloc(const RustRecoverCtx *ctx, ut64 addr) {
	if (!ctx->has_relocs || !ctx->obj || !ctx->obj->relocs || !ctx->obj->relocs->relocs) {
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
		if (ctx->is_pe && storage->relocs[idx]->type == PE_RELOC_TYPE_ABSOLUTE) {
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
	static const char *const excluded[] = {
		".rsrc",
		".reloc",
		".pdata",
		".idata",
		".tls",
		".eh_frame",
		".symtab",
		".strtab",
		".shstrtab",
	};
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
	if (!sec->name) {
		return true;
	}
	if (rz_str_startswith(sec->name, ".debug")) {
		return false;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(excluded); i++) {
		if (RZ_STR_EQ(sec->name, excluded[i])) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Collects backed virtual address ranges of candidate Rust data sections.
 */
static void collect_memory_ranges(RustRecoverCtx *ctx) {
	const RzPVector /*<RzBinSection *>*/ *sections = rz_bin_object_get_sections_all(ctx->obj);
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
		ut64 scan_size = sec->size > 0 ? RZ_MIN(sec->size, sec->vsize) : sec->vsize;
		if (UT64_ADD_OVFCHK(start, scan_size)) {
			continue;
		}
		ut64 end = start + scan_size;
		if (section_is_rust_data_candidate(sec, !has_named)) {
			RustMemRange r = { .start = start, .end = end };
			rz_vector_push(&ctx->data_ranges, &r);
		}
	}
}

static bool ensure_str_buf(RustRecoverCtx *ctx, size_t str_len) {
	size_t req = str_len + RUST_BUF_HEADROOM;
	if (req <= ctx->buf_cap) {
		return true;
	}
	size_t new_cap = RZ_MAX(req, (size_t)RUST_BUF_MIN_CAP);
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

/**
 * \brief Validates that \p buf contains a printable Rust UTF-8 string slice.
 */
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
		if (rz_unicode_code_point_is_control(cp)) {
			if (cp != '\t' && cp != '\n' && cp != '\r') {
				return false;
			}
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
	if (printable < RUST_MIN_PRINTABLE_CHARS) {
		return false;
	}
	if (strict_unreloc && (all_same || ascii_alnum * RUST_UNRELOC_ALNUM_RATIO_DIV < printable)) {
		return false;
	}
	return true;
}

/**
 * \brief Inserts or updates a recovered Rust UTF-8 string in the binary string database.
 */
static bool add_or_update_rust_bin_string(RzCore *core, const char *str, ut64 vaddr, ut32 size) {
	RzBin *bin = rz_core_get_bin(core);
	RzBinFile *bf = bin ? rz_bin_cur(bin) : NULL;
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
		existing->length = (ut32)rz_utf8_strnlen((const ut8 *)dup, size);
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
	bstr->length = (ut32)rz_utf8_strnlen((const ut8 *)dup, size);
	bstr->size = size;
	bstr->string = dup;
	bstr->type = RZ_STRING_ENC_UTF8;
	if (!rz_bin_string_database_add(bf->o->strings, bstr)) {
		rz_bin_string_free(bstr);
		return false;
	}
	return true;
}

/**
 * \brief Validates and registers a recovered Rust `&str` slice, metadata, flag, and xref.
 */
static bool register_rust_string(RustRecoverCtx *ctx, ut64 str_addr, ut64 str_size,
	ut64 xref_from, bool strict_unreloc) {
	if (str_size < RUST_MIN_STRING_SIZE || str_size > RUST_MAX_STRING_SIZE ||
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

	size_t flag_len = RZ_MIN((size_t)str_size, (size_t)RUST_FLAG_MAX_NAME_LEN);
	memcpy(ctx->flag_buf, RUST_FLAG_STR_PREFIX, RUST_FLAG_STR_PREFIX_LEN);
	memcpy(ctx->flag_buf + RUST_FLAG_STR_PREFIX_LEN, ctx->raw_buf, flag_len);
	ctx->flag_buf[RUST_FLAG_STR_PREFIX_LEN + flag_len] = '\0';
	rz_name_filter(ctx->flag_buf + RUST_FLAG_STR_PREFIX_LEN, (int)flag_len, true);
	if (strlen(ctx->flag_buf) <= RUST_FLAG_STR_PREFIX_LEN) {
		snprintf(ctx->flag_buf, ctx->buf_cap, "str.rust.%" PFMT64x, str_addr);
	} else {
		RzFlagItem *clash = rz_flag_get(ctx->core->flags, ctx->flag_buf);
		if (clash && clash->offset != str_addr) {
			size_t cur_len = strlen(ctx->flag_buf);
			snprintf(ctx->flag_buf + cur_len, ctx->buf_cap - cur_len, "_%" PFMT64x, str_addr);
		}
	}

	RzSpace *str_space = rz_flag_space_get(ctx->core->flags, RZ_FLAGS_FS_STRINGS);
	RzFlagItem *old_str = rz_flag_get_by_spaces(ctx->core->flags, str_addr, RZ_FLAGS_FS_STRINGS, NULL);
	if (old_str && str_space && old_str->space == str_space) {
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
	if (len < RUST_MIN_PANIC_PATH_LEN || len > RUST_MAX_PANIC_PATH_LEN ||
		memcmp(path + len - RUST_SRC_EXT_LEN, RUST_SRC_EXT, RUST_SRC_EXT_LEN)) {
		return false;
	}
	bool has_sep = false;
	for (size_t i = 0; i < len; i++) {
		ut8 c = (ut8)path[i];
		if (c < RUST_ASCII_PRINT_MIN || c >= RZ_UNICODE_LAST_ASCII) {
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
		for (size_t i = 0; i < len - RUST_SRC_EXT_LEN; i++) {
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
	static const char *const substr_markers[] = {
		"/library/core/",
		"\\library\\core\\",
		"/library/std/",
		"\\library\\std\\",
		"/library/alloc/",
		"\\library\\alloc\\",
		"/library/panic_",
		"\\library\\panic_",
		"/src/libcore/",
		"\\src\\libcore\\",
		"/src/libstd/",
		"\\src\\libstd\\",
		"/src/libstd_unicode/",
		"\\src\\libstd_unicode\\",
		"/src/liballoc/",
		"\\src\\liballoc\\",
		"/src/libpanic_",
		"\\src\\libpanic_",
		"/rustc/",
		"\\rustc\\",
		"/rustc-",
		"\\rustc-",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(substr_markers); i++) {
		if (strstr(path, substr_markers[i])) {
			return true;
		}
	}
	static const char *const prefix_markers[] = {
		"library/core/",
		"library\\core\\",
		"library/std/",
		"library\\std\\",
		"library/alloc/",
		"library\\alloc\\",
		"library/panic_",
		"library\\panic_",
		"src/libcore/",
		"src\\libcore\\",
		"src/libstd/",
		"src\\libstd\\",
		"src/libstd_unicode/",
		"src\\libstd_unicode\\",
		"src/liballoc/",
		"src\\liballoc\\",
		"src/libpanic_",
		"src\\libpanic_",
		"core/src/",
		"core\\src\\",
		"std/src/",
		"std\\src\\",
		"alloc/src/",
		"alloc\\src\\",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(prefix_markers); i++) {
		if (rz_str_startswith(path, prefix_markers[i])) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Extracts the Cargo crate name from a panic source path when present.
 */
static RZ_OWN char *extract_cargo_crate_name(const char *path) {
	static const struct {
		const char *marker;
		bool skip_index_dir;
	} markers[] = {
		{ "registry/src/", true },
		{ "registry\\src\\", true },
		{ "/cargo/registry/", true },
		{ "\\cargo\\registry\\", true },
		{ "/rust/deps/", false },
		{ "/rust/deps\\", false },
		{ "\\rust\\deps\\", false },
		{ ".cargo/git/checkouts/", false },
		{ ".cargo\\git\\checkouts\\", false },
		{ "/vendor/", false },
		{ "\\vendor\\", false },
	};
	const char *p = NULL;
	size_t skip_prefix = 0;
	bool skip_index_dir = false;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(markers); i++) {
		p = strstr(path, markers[i].marker);
		if (p) {
			skip_prefix = strlen(markers[i].marker);
			skip_index_dir = markers[i].skip_index_dir;
			break;
		}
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
	if (clen == 0 || clen > RUST_MAX_CRATE_NAME_LEN) {
		return NULL;
	}
	return rz_str_ndup(p, clen);
}

static void add_unique_string(RzPVector /*<char *>*/ *vec, RzSetS *seen, const char *s) {
	if (RZ_STR_ISEMPTY(s) || rz_set_s_contains(seen, s)) {
		return;
	}
	char *dup = rz_str_dup(s);
	if (!dup) {
		return;
	}
	if (!rz_pvector_push(vec, dup)) {
		free(dup);
		return;
	}
	rz_set_s_add(seen, dup);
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

static bool try_recover_panic_location(RustRecoverCtx *ctx, ut64 entry_va,
	ut64 str_ptr, ut64 str_len, const ut8 *line_col_buf) {
	if (str_len < RUST_MIN_PANIC_PATH_LEN || str_len > RUST_MAX_PANIC_PATH_LEN ||
		!range_contains(&ctx->data_ranges, str_ptr, str_len)) {
		return false;
	}
	ut32 line = rz_read_ble32(line_col_buf, ctx->big_endian);
	ut32 col = rz_read_ble32(line_col_buf + RUST_PANIC_COL_OFFSET, ctx->big_endian);
	if (line < 1 || line > RUST_MAX_PANIC_LINE || col < 1 || col > RUST_MAX_PANIC_COL) {
		return false;
	}
	if (!ensure_str_buf(ctx, (size_t)str_len)) {
		return false;
	}
	int pr = rz_io_nread_at(ctx->core->io, str_ptr, (ut8 *)ctx->raw_buf, (int)str_len);
	if (pr != (int)str_len || !is_valid_rust_source_path(ctx->raw_buf, (size_t)str_len)) {
		return false;
	}
	RzCoreRustPanicLoc *loc = RZ_NEW0(RzCoreRustPanicLoc);
	if (!loc) {
		return false;
	}
	loc->addr = entry_va;
	loc->file_addr = str_ptr;
	loc->file = rz_str_ndup(ctx->raw_buf, (size_t)str_len);
	if (!loc->file) {
		rust_panic_loc_free(loc);
		return false;
	}
	loc->crate_name = extract_cargo_crate_name(loc->file);
	loc->line = line;
	loc->col = col;
	loc->is_user_code = !loc->crate_name && !is_rust_stdlib_path(loc->file);
	if (!rz_pvector_push(ctx->info->panic_locs, loc)) {
		rust_panic_loc_free(loc);
		return false;
	}
	add_unique_string(ctx->info->source_files, ctx->seen_source_files, loc->file);
	if (loc->crate_name) {
		add_unique_string(ctx->info->crates, ctx->seen_crates, loc->crate_name);
	} else if (loc->is_user_code) {
		add_unique_string(ctx->info->user_files, ctx->seen_user_files, loc->file);
	}
	register_rust_string(ctx, str_ptr, str_len, entry_va, false);
	// Annotate any existing xrefs pointing to this panic::Location.
	RzList /*<RzAnalysisXRef *>*/ *xrefs = rz_analysis_xrefs_get_to(ctx->core->analysis, entry_va);
	if (xrefs) {
		RzListIter *xit;
		RzAnalysisXRef *xr;
		rz_list_foreach (xrefs, xit, xr) {
			annotate_panic_location_ref(ctx, xr->from, loc);
		}
		rz_list_free(xrefs);
	}
	return true;
}

/**
 * \brief Scans data sections for `core::panic::Location` records and static `&str` pairs.
 */
static void recover_rust_panic_locations_and_data_strings(RustRecoverCtx *ctx) {
	ut8 *buf = malloc(RUST_SCAN_CHUNK_SZ);
	if (!buf) {
		return;
	}
	const ut32 pair_size = ctx->word_size * RUST_SLICE_FIELDS;
	const ut32 loc_size = pair_size + RUST_PANIC_LINE_COL_SIZE;

	RustMemRange *r;
	rz_vector_foreach (&ctx->data_ranges, r) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 rem = r->start % ctx->word_size;
		if (rem != 0 && UT64_ADD_OVFCHK(r->start, ctx->word_size - rem)) {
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
					try_recover_panic_location(ctx, entry_va, str_ptr, str_len, buf + i + pair_size)) {
					i += loc_size;
					continue;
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

/**
 * \brief Recovers Rust data-section `&str` literals, `core::panic::Location` entries,
 *        Cargo crates, and user `.rs` source files.
 *
 * \param core RzCore pointer
 * \return Owned \ref RzCoreRustInfo summary, or NULL on error
 */
RZ_API RZ_OWN RzCoreRustInfo *rz_core_analysis_recover_rust_metadata(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core && core->io && core->analysis && core->rasm, NULL);
	RzBin *bin = rz_core_get_bin(core);
	rz_return_val_if_fail(bin, NULL);

	RzBinObject *obj = rz_bin_cur_object(bin);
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
	ctx.bits = rz_analysis_get_address_bits(core->analysis);
	ctx.word_size = ctx.bits / RUST_BITS_PER_BYTE;
	ctx.big_endian = rz_asm_is_big_endian_set(core->rasm);
	ctx.is_pe = obj->info && obj->info->rclass && RZ_STR_EQ(obj->info->rclass, "pe");
	ctx.pe_baddr = ctx.is_pe ? rz_bin_get_baddr(bin) : UT64_MAX;
	rz_vector_init(&ctx.data_ranges, sizeof(RustMemRange), NULL, NULL);
	ctx.seen_strings = rz_set_u_new();
	ctx.seen_loc_xrefs = rz_set_u_new();
	ctx.seen_crates = rz_set_s_new(HT_STR_DUP);
	ctx.seen_user_files = rz_set_s_new(HT_STR_DUP);
	ctx.seen_source_files = rz_set_s_new(HT_STR_DUP);

	if (!ctx.seen_strings || !ctx.seen_loc_xrefs ||
		!ctx.seen_crates || !ctx.seen_user_files || !ctx.seen_source_files) {
		rz_core_rust_info_free(info);
		info = NULL;
		goto cleanup;
	}
	if (ctx.bits != 32 && ctx.bits != 64) {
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
	rz_set_s_free(ctx.seen_crates);
	rz_set_s_free(ctx.seen_user_files);
	rz_set_s_free(ctx.seen_source_files);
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
	rz_return_val_if_fail(core && rz_core_get_bin(core) && core->io && core->analysis && core->rasm, 0);
	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	if (!info) {
		return 0;
	}
	ut32 count = info->strings_recovered;
	rz_core_rust_info_free(info);
	return count;
}
