// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_flirt.h>
#include <ctype.h>
#include <errno.h>
#include <sdb.h>

#define SIGDB_DECIMAL_BASE 10

/**
 * \brief      Frees a RzSigDBEntry structure
 *
 * \param[in]  entry The RzSigDBEntry to free
 */
RZ_API void rz_sign_sigdb_signature_free(RZ_NULLABLE RzSigDBEntry *entry) {
	if (!entry) {
		return;
	}
	// base_name points to file_path, so there is no need to call free
	// short_path points to file_path, so there is no need to call free
	free(entry->bin_name);
	free(entry->arch_name);
	free(entry->file_path);
	free(entry->details);
	free(entry->meta.lang);
	free(entry->meta.os);
	free(entry->meta.toolchain);
	free(entry);
}

static int sigdb_linker_ver_cmp(ut32 a_maj, ut32 a_min, ut32 b_maj, ut32 b_min) {
	if (a_maj != b_maj) {
		return a_maj < b_maj ? -1 : 1;
	}
	if (a_min != b_min) {
		return a_min < b_min ? -1 : 1;
	}
	return 0;
}

static bool sigdb_linker_range_is_inverted(RZ_NONNULL const RzSigDBLinkerVer *lo, RZ_NONNULL const RzSigDBLinkerVer *hi) {
	if (!lo->has_major || !hi->has_major) {
		return false;
	}
	const ut32 lo_min = lo->has_minor ? lo->minor : 0;
	const ut32 hi_max = hi->has_minor ? hi->minor : UT32_MAX;
	return sigdb_linker_ver_cmp(lo->major, lo_min, hi->major, hi_max) > 0;
}

static bool sigdb_parse_linker_ver(RZ_NONNULL const char *str, RZ_NONNULL RzSigDBLinkerVer *out) {
	ZERO_FILL(*out);
	while (*str && isspace((unsigned char)*str)) {
		str++;
	}
	if (!IS_DIGIT((ut8)*str)) {
		return false;
	}
	errno = 0;
	char *end = NULL;
	unsigned long major = strtoul(str, &end, SIGDB_DECIMAL_BASE);
	if (errno || major > UT32_MAX) {
		return false;
	}
	if (*end == '.') {
		if (!IS_DIGIT((ut8)end[1])) {
			return false;
		}
		errno = 0;
		char *end2 = NULL;
		unsigned long minor = strtoul(end + 1, &end2, SIGDB_DECIMAL_BASE);
		if (errno || minor > UT32_MAX) {
			return false;
		}
		while (*end2 && isspace((unsigned char)*end2)) {
			end2++;
		}
		if (*end2 != '\0') {
			return false;
		}
		out->major = (ut32)major;
		out->minor = (ut32)minor;
		out->has_major = true;
		out->has_minor = true;
		return true;
	}
	while (*end && isspace((unsigned char)*end)) {
		end++;
	}
	if (*end != '\0') {
		return false;
	}
	out->major = (ut32)major;
	out->has_major = true;
	return true;
}

static RZ_OWN Sdb *sigdb_load_meta(RZ_NONNULL const char *sigdb_path) {
	char *meta_path = rz_file_path_join(sigdb_path, RZ_SIGDB_META_FILENAME);
	if (!meta_path || !rz_file_is_regular(meta_path)) {
		free(meta_path);
		return NULL;
	}
	Sdb *meta_db = sdb_new0();
	if (!meta_db) {
		free(meta_path);
		return NULL;
	}
	if (!sdb_text_load(meta_db, meta_path)) {
		RZ_LOG_WARN("sigdb: failed to load metadata '%s'\n", meta_path);
		sdb_free(meta_db);
		free(meta_path);
		return NULL;
	}
	free(meta_path);
	return meta_db;
}

static void sigdb_parse_linker_field(RZ_NONNULL Sdb *ns, RZ_NONNULL const char *key, RZ_NONNULL const char *entry_name, RZ_NONNULL RzSigDBLinkerVer *out) {
	const char *val = sdb_const_get(ns, key);
	if (RZ_STR_ISNOTEMPTY(val) && !sigdb_parse_linker_ver(val, out)) {
		RZ_LOG_WARN("sigdb: invalid %s '%s' for %s\n", key, val, entry_name);
	}
}

static void sigdb_entry_apply_meta(RZ_NONNULL RzSigDBEntry *entry, RZ_NULLABLE Sdb *meta_db) {
	if (!meta_db || RZ_STR_ISEMPTY(entry->short_path)) {
		return;
	}
	char *ns_path = rz_str_dup(entry->short_path);
	if (!ns_path) {
		return;
	}
	rz_str_replace_char(ns_path, '\\', '/');
	Sdb *ns = sdb_ns_path(meta_db, ns_path, 0);
	free(ns_path);
	if (!ns) {
		return;
	}
	entry->meta.has_meta = true;
	const char *val = sdb_const_get(ns, "lang");
	if (RZ_STR_ISNOTEMPTY(val)) {
		entry->meta.lang = rz_str_dup(val);
	}
	val = sdb_const_get(ns, "os");
	if (RZ_STR_ISNOTEMPTY(val)) {
		entry->meta.os = rz_str_dup(val);
	}
	val = sdb_const_get(ns, "toolchain");
	if (RZ_STR_ISNOTEMPTY(val)) {
		entry->meta.toolchain = rz_str_dup(val);
	}
	sigdb_parse_linker_field(ns, "linker_min", entry->short_path, &entry->meta.linker_min);
	sigdb_parse_linker_field(ns, "linker_max", entry->short_path, &entry->meta.linker_max);
	if (sigdb_linker_range_is_inverted(&entry->meta.linker_min, &entry->meta.linker_max)) {
		RZ_LOG_WARN("sigdb: inverted linker_min/linker_max range for %s\n", entry->short_path);
		ZERO_FILL(entry->meta.linker_min);
		ZERO_FILL(entry->meta.linker_max);
	}
	sigdb_parse_linker_field(ns, "linker_prefer_min", entry->short_path, &entry->meta.linker_prefer_min);
	sigdb_parse_linker_field(ns, "linker_prefer_max", entry->short_path, &entry->meta.linker_prefer_max);
	if (sigdb_linker_range_is_inverted(&entry->meta.linker_prefer_min, &entry->meta.linker_prefer_max)) {
		RZ_LOG_WARN("sigdb: inverted linker_prefer_min/linker_prefer_max range for %s\n", entry->short_path);
		ZERO_FILL(entry->meta.linker_prefer_min);
		ZERO_FILL(entry->meta.linker_prefer_max);
	}
}

static int sigdb_signature_cmp(const RzSigDBEntry *a, const RzSigDBEntry *b, void *user) {
	return strcmp(a->short_path, b->short_path);
}

static bool sigdb_signature_resolve_details(RzSigDBEntry *entry, size_t path_len, bool with_details) {
	char *bin_end = NULL;
	char *arch_end = NULL;
	char *bits_end = NULL;
	char copy_path[1024] = { 0 };
	RzFlirtNode *node = NULL;
	RzFlirtInfo info = { 0 };
	RzBuffer *buffer = NULL;

#if __WINDOWS__
	rz_str_replace_char(entry->file_path, '/', '\\');
#endif
	// expected path elf/x86/64/signature.sig/.pat
	strncpy(copy_path, entry->file_path + path_len, sizeof(copy_path) - 1);
	entry->base_name = rz_file_basename(entry->file_path);
	entry->short_path = entry->file_path + path_len;

	if (!(bin_end = strstr(copy_path, RZ_SYS_DIR))) {
		RZ_LOG_WARN("sigdb: folder structure is invalid (missing bin name).\n");
		return false;
	} else if (!(arch_end = strstr(bin_end + strlen(RZ_SYS_DIR), RZ_SYS_DIR))) {
		RZ_LOG_WARN("sigdb: folder structure is invalid (missing arch name).\n");
		return false;
	} else if (!(bits_end = strstr(arch_end + strlen(RZ_SYS_DIR), RZ_SYS_DIR))) {
		RZ_LOG_WARN("sigdb: folder structure is invalid (missing arch bits).\n");
		return false;
	}

	if (!with_details) {
		goto skip_details;
	}

	buffer = rz_buf_new_file(entry->file_path, O_RDONLY, 0);
	if (!buffer) {
		RZ_LOG_WARN("sigdb: cannot open signature file '%s'.\n", entry->file_path);
		return false;
	}

	if (rz_str_endswith(entry->base_name, ".sig")) {
		bool success = rz_sign_flirt_parse_header_compressed_pattern_from_buffer(buffer, &info);
		rz_buf_free(buffer);
		if (!success) {
			return false;
		}

		entry->details = RZ_STR_DUP(info.u.sig.name);
		entry->n_modules = info.u.sig.n_modules;
	} else {
		node = rz_sign_flirt_parse_string_pattern_from_buffer(buffer, RZ_FLIRT_NODE_OPTIMIZE_NONE, &info);
		rz_buf_free(buffer);
		if (!node) {
			return false;
		}

		entry->n_modules = info.u.pat.n_modules;
	}
	rz_sign_flirt_node_free(node);
	rz_sign_flirt_info_fini(&info);

skip_details:
	bin_end[0] = 0;
	entry->bin_name = rz_str_dup(copy_path);
	arch_end[0] = 0;
	entry->arch_name = rz_str_dup(bin_end + strlen(RZ_SYS_DIR));
	bits_end[0] = 0;
	entry->arch_bits = rz_get_input_num_value(NULL, arch_end + strlen(RZ_SYS_DIR));

	return true;
}

/**
 * \brief Returns a database of signatures loaded from the signature database path
 *
 * \param  sigdb_path    The signature database path/location
 * \param  with_details  When true, opens each signature within the db for extra details
 * \return List of entries
 */
RZ_API RZ_OWN RzSigDb *rz_sign_sigdb_load_database(RZ_NONNULL const char *sigdb_path, bool with_details) {
	rz_return_val_if_fail(RZ_STR_ISNOTEMPTY(sigdb_path), NULL);
	char glob[1024];
	if (!rz_file_is_directory(sigdb_path)) {
		RZ_LOG_ERROR("sigdb path is unknown or invalid (path: %s)\n", sigdb_path);
		return NULL;
	}
	size_t path_len = strlen(sigdb_path) + 1; // ignoring also the filesystem separator
	RzSigDb *sigs = rz_sign_sigdb_new();
	if (!sigs) {
		RZ_LOG_ERROR("cannot allocate signature database\n");
		return NULL;
	}

	rz_strf(glob, RZ_JOIN_2_PATHS("%s", "**"), sigdb_path);
	RzList *files = rz_file_globsearch(glob, 10);
	Sdb *meta_db = sigdb_load_meta(sigdb_path);
	char *file = NULL;
	RzListIter *iter = NULL;
	RzSigDBEntry *sig = NULL;

	rz_list_foreach (files, iter, file) {
		if (!rz_str_endswith(file, ".pat") && !rz_str_endswith(file, ".sig")) {
			continue;
		}

		sig = RZ_NEW0(RzSigDBEntry);
		if (!sig) {
			goto fail;
		}

		sig->file_path = rz_str_dup(file);
		if (!sig->file_path || !sigdb_signature_resolve_details(sig, path_len, with_details)) {
			rz_sign_sigdb_signature_free(sig);
			goto fail;
		}
		sigdb_entry_apply_meta(sig, meta_db);
		rz_sign_sigdb_add_entry(sigs, sig);
	}
	sdb_free(meta_db);
	rz_list_free(files);
	return sigs;

fail:
	sdb_free(meta_db);
	rz_list_free(files);
	rz_sign_sigdb_free(sigs);
	return NULL;
}

/**
 * \brief Add a new signature entry to a database
 *
 * \param db Database of signatures
 * \param entry Single signature entry to add to the database
 * \return true if the signature entry was correctly added to the database, false otherwise
 */
RZ_API bool rz_sign_sigdb_add_entry(RZ_NONNULL RzSigDb *db, RZ_NONNULL const RzSigDBEntry *entry) {
	rz_return_val_if_fail(db && entry, false);
	return ht_pu_insert(db->entries, entry, 1);
}

struct sigdb_move_data_t {
	RzSigDb *src;
	RzSigDb *dst;
};

static bool sigdb_move_entry(void *user, const void *k, const ut64 v) {
	struct sigdb_move_data_t *move_data = (struct sigdb_move_data_t *)user;
	rz_sign_sigdb_add_entry(move_data->dst, k);
	ht_pu_delete(move_data->src->entries, k);
	return true;
}

/**
 * \brief Merge the signatures from \p db2 into \p db
 *
 * Data within \p db2 is moved into \p db, making it empty.
 *
 * \param db Database of signatures to extend
 * \param db2 Database of signatures that need to be merged into \p db
 * \return true if the databases were correctly merged, false otherwise
 */
RZ_API bool rz_sign_sigdb_merge(RZ_NONNULL RzSigDb *db, RZ_NONNULL RzSigDb *db2) {
	rz_return_val_if_fail(db && db2, false);
	struct sigdb_move_data_t opt = {
		.src = db2,
		.dst = db,
	};
	db2->entries->opt.finiKV = NULL;
	ht_pu_foreach(db2->entries, sigdb_move_entry, &opt);
	return true;
}

static int ut32cmp(int a, int b) {
	if (a < b) {
		return -1;
	}
	if (a > b) {
		return 1;
	}
	return 0;
}

static int strcmp_null(const char *a, const char *b) {
	if (!a && !b) {
		return 0;
	}
	if (!a && b) {
		return -1;
	}
	if (a && !b) {
		return 1;
	}
	return strcmp(a, b);
}

static int sigdb_entry_cmp(const void *a, const void *b) {
#define field_cmp(fname, cmpfunction) \
	do { \
		int r = cmpfunction(sa->fname, sb->fname); \
		if (r != 0) { \
			return r; \
		} \
	} while (0)

	const RzSigDBEntry *sa = (const RzSigDBEntry *)a;
	const RzSigDBEntry *sb = (const RzSigDBEntry *)b;
	field_cmp(bin_name, strcmp_null);
	field_cmp(arch_name, strcmp_null);
	field_cmp(arch_bits, ut32cmp);
	field_cmp(base_name, strcmp_null);
	field_cmp(short_path, strcmp_null);
	field_cmp(file_path, strcmp_null);
	field_cmp(details, strcmp_null);
	field_cmp(n_modules, ut32cmp);
	return 0;
#undef field_cmp
}

static ut32 sigdb_entry_hash(const void *k) {
	const RzSigDBEntry *s = (const RzSigDBEntry *)k;
	ut32 r = sdb_hash(s->bin_name);
	r ^= sdb_hash(s->arch_name);
	r ^= s->arch_bits;
	r ^= sdb_hash(s->short_path);
	return r;
}

static void ht_pu_sigdb_finikv(HtPUKv *kv, RZ_UNUSED void *user) {
	if (!kv) {
		return;
	}
	rz_sign_sigdb_signature_free(kv->key);
}

/**
 * \brief Create a new empty \p RzSigDb instance
 */
RZ_API RZ_OWN RzSigDb *rz_sign_sigdb_new(void) {
	RzSigDb *db = RZ_NEW0(RzSigDb);
	if (!db) {
		return NULL;
	}
	HtPUOptions opt = { 0 };
	opt.cmp = sigdb_entry_cmp,
	opt.hashfn = sigdb_entry_hash,
	opt.finiKV = ht_pu_sigdb_finikv;
	db->entries = ht_pu_new_opt(&opt);
	if (!db->entries) {
		free(db);
		return NULL;
	}
	return db;
}

RZ_API void rz_sign_sigdb_free(RzSigDb *db) {
	if (!db) {
		return;
	}
	ht_pu_free(db->entries);
	free(db);
}

static bool sigdb_to_list(void *user, const void *k, const ut64 v) {
	RzList *l = (RzList *)user;
	rz_list_append(l, (void *)k);
	return true;
}

/**
 * \brief Return the signature database as a list of entries
 */
RZ_API RZ_OWN RzList /*<RzSigDBEntry *>*/ *rz_sign_sigdb_list(RZ_NONNULL const RzSigDb *db) {
	rz_return_val_if_fail(db, NULL);

	RzList *res = rz_list_newf((RzListFree)rz_sign_sigdb_signature_free);
	if (!res) {
		return NULL;
	}
	ht_pu_foreach(db->entries, sigdb_to_list, res);
	rz_list_sort(res, (RzListComparator)sigdb_signature_cmp, NULL);
	return res;
}

static bool sigdb_is_cxx_token(const char *s, size_t len) {
	return (len == 3 && (!rz_str_ncasecmp(s, "c++", 3) || !rz_str_ncasecmp(s, "cxx", 3))) ||
		(len == 4 && !rz_str_ncasecmp(s, "msvc", 4));
}

static bool sigdb_token_equals(const char *tok, size_t tok_len, const char *val, size_t val_len, bool normalize_cxx) {
	if (tok_len == val_len && !rz_str_ncasecmp(tok, val, tok_len)) {
		return true;
	}
	if (!normalize_cxx) {
		return false;
	}
	return sigdb_is_cxx_token(tok, tok_len) && sigdb_is_cxx_token(val, val_len);
}

static bool sigdb_csv_contains(RZ_NONNULL const char *csv, RZ_NONNULL const char *value, bool normalize_cxx) {
	const size_t val_len = strlen(value);
	const char *p = csv;
	while (*p) {
		while (*p && (isspace((unsigned char)*p) || *p == ',')) {
			p++;
		}
		if (!*p) {
			break;
		}
		const char *start = p;
		while (*p && *p != ',') {
			p++;
		}
		const char *end = p;
		while (end > start && isspace((unsigned char)end[-1])) {
			end--;
		}
		if (end > start && sigdb_token_equals(start, (size_t)(end - start), value, val_len, normalize_cxx)) {
			return true;
		}
	}
	return false;
}

static bool sigdb_linker_range_matches(RZ_NONNULL const RzSigDBLinkerVer *lo, RZ_NONNULL const RzSigDBLinkerVer *hi, RZ_NONNULL const RzSigDBLinkerVer *target) {
	if (sigdb_linker_range_is_inverted(lo, hi)) {
		return false;
	}
	if (!target->has_major || (!lo->has_major && !hi->has_major)) {
		return true;
	}
	const ut32 t_lo_min = target->has_minor ? target->minor : 0;
	const ut32 t_hi_min = target->has_minor ? target->minor : UT32_MAX;
	if (lo->has_major) {
		const ut32 p_lo_min = lo->has_minor ? lo->minor : 0;
		if (sigdb_linker_ver_cmp(target->major, t_hi_min, lo->major, p_lo_min) < 0) {
			return false;
		}
	}
	if (hi->has_major) {
		const ut32 p_hi_min = hi->has_minor ? hi->minor : UT32_MAX;
		if (sigdb_linker_ver_cmp(target->major, t_lo_min, hi->major, p_hi_min) > 0) {
			return false;
		}
	}
	return true;
}

static bool sigdb_linker_matches(RZ_NONNULL const RzSigDBMeta *meta, RZ_NONNULL const RzSigDBLinkerVer *target) {
	return sigdb_linker_range_matches(&meta->linker_min, &meta->linker_max, target);
}

/**
 * \brief Return whether a sigdb entry matches the detected binary metadata.
 *
 * Uses declarative metadata loaded from \c sigdb.sdb.txt when available.
 * Missing or unknown target fields fail open (except \c lang when explicitly
 * constrained by a signature pack, unless \c unknown is listed). Entries
 * without manifest metadata fail open except for legacy \c c++ library packs.
 *
 * \param entry  SigDB entry to evaluate
 * \param target Target binary metadata (language, OS, toolchain, linker version)
 * \return true if the signature should be applied, false if it should be skipped
 */
RZ_API bool rz_sign_sigdb_entry_matches(RZ_NONNULL const RzSigDBEntry *entry, RZ_NONNULL const RzSigDBTarget *target) {
	rz_return_val_if_fail(entry && target, false);

	if (!entry->meta.has_meta) {
		if (RZ_STR_ISNOTEMPTY(entry->base_name) && rz_str_casestr(entry->base_name, "c++")) {
			// Legacy fallback when sigdb.sdb.txt is absent: C++ libs cause false positives on C binaries.
			return RZ_STR_ISNOTEMPTY(target->lang) &&
				sigdb_csv_contains("c++,rust", target->lang, true);
		}
		return true;
	}

	if (RZ_STR_ISNOTEMPTY(entry->meta.lang)) {
		if (RZ_STR_ISEMPTY(target->lang)) {
			if (!sigdb_csv_contains(entry->meta.lang, "unknown", false)) {
				return false;
			}
		} else if (!sigdb_csv_contains(entry->meta.lang, target->lang, true)) {
			return false;
		}
	}

	if (RZ_STR_ISNOTEMPTY(entry->meta.os) && RZ_STR_ISNOTEMPTY(target->os)) {
		if (!sigdb_csv_contains(entry->meta.os, target->os, false)) {
			return false;
		}
	}

	if (RZ_STR_ISNOTEMPTY(entry->meta.toolchain) && RZ_STR_ISNOTEMPTY(target->toolchain)) {
		if (!sigdb_csv_contains(entry->meta.toolchain, target->toolchain, false)) {
			return false;
		}
	}

	return sigdb_linker_matches(&entry->meta, &target->linker);
}

#define SIGDB_SCORE_LINKER_PREFER 8
#define SIGDB_SCORE_LINKER_COMPAT 4
#define SIGDB_SCORE_TOOLCHAIN     2
#define SIGDB_SCORE_OS            1
#define SIGDB_SCORE_LANG          1

/**
 * \brief Return a specificity score for ordering matching sigdb entries.
 *
 * Returns \c -1 when \p entry does not match \p target. Otherwise returns a
 * non-negative score where packs matching an exact preferred linker range
 * (\c linker_prefer_min .. \c linker_prefer_max) rank ahead of broader
 * ABI-compatible packs and unconstrained packs, so exact-version symbol names
 * win before sibling fallback packs fill missing symbols.
 *
 * \param entry  SigDB entry to score
 * \param target Target binary metadata
 * \return Non-negative specificity score on match, or -1 if entry does not match
 */
RZ_API int rz_sign_sigdb_entry_score(RZ_NONNULL const RzSigDBEntry *entry, RZ_NONNULL const RzSigDBTarget *target) {
	rz_return_val_if_fail(entry && target, -1);
	if (!rz_sign_sigdb_entry_matches(entry, target)) {
		return -1;
	}
	if (!entry->meta.has_meta) {
		return 0;
	}
	int score = 0;
	if (RZ_STR_ISNOTEMPTY(entry->meta.lang) && RZ_STR_ISNOTEMPTY(target->lang)) {
		score += SIGDB_SCORE_LANG;
	}
	if (RZ_STR_ISNOTEMPTY(entry->meta.os) && RZ_STR_ISNOTEMPTY(target->os)) {
		score += SIGDB_SCORE_OS;
	}
	if (RZ_STR_ISNOTEMPTY(entry->meta.toolchain) && RZ_STR_ISNOTEMPTY(target->toolchain)) {
		score += SIGDB_SCORE_TOOLCHAIN;
	}
	if (target->linker.has_major && (entry->meta.linker_min.has_major || entry->meta.linker_max.has_major)) {
		score += SIGDB_SCORE_LINKER_COMPAT;
	}
	if (target->linker.has_major && target->linker.has_minor &&
		(entry->meta.linker_prefer_min.has_major || entry->meta.linker_prefer_max.has_major) &&
		sigdb_linker_range_matches(&entry->meta.linker_prefer_min, &entry->meta.linker_prefer_max, &target->linker)) {
		score += SIGDB_SCORE_LINKER_PREFER;
	}
	return score;
}

#undef SIGDB_SCORE_LANG
#undef SIGDB_SCORE_OS
#undef SIGDB_SCORE_TOOLCHAIN
#undef SIGDB_SCORE_LINKER_COMPAT
#undef SIGDB_SCORE_LINKER_PREFER
#undef SIGDB_DECIMAL_BASE
