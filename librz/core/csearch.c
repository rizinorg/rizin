// SPDX-FileCopyrightText: 2024-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2024-2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_config.h>
#include <rz_util/rz_str.h>
#include <rz_util/rz_log.h>
#include <rz_util/rz_regex.h>
#include <rz_util/rz_file.h>
#include <rz_core.h>
#include <rz_search.h>
#include "core_private.h"
#include <rz_util/rz_assert.h>
#include <rz_util/rz_str_search.h>

/**
 * \brief Sets up the search find options according to the core config.
 *
 * \param core The core to get the config from.
 *
 * \return The find options to use. Or NULL in case of failure.
 */
RZ_API RZ_OWN RzSearchFindOpt *rz_core_setup_default_search_find_opts(RzCore *core) {
	rz_return_val_if_fail(core, NULL);
	RzSearchFindOpt *fopts = rz_search_find_opt_new();
	if (!fopts) {
		RZ_LOG_ERROR("Failed allocating find options.\n");
		return NULL;
	}
	if (!(rz_search_find_opt_set_overlap_match(fopts, rz_config_get_b(core->config, "search.overlap")) &&
		    rz_search_find_opt_set_alignment(fopts, rz_config_get_i(core->config, "search.align")))) {
		RZ_LOG_ERROR("Failed set find options.\n");
		rz_search_find_opt_free(fopts);
		return NULL;
	}
	return fopts;
}

/**
 * \brief Tells whether searches print their running hit count.
 *
 * \param core The core whose configuration and console to check.
 *
 * \return True if search.show_progress asks for it and the console is interactive.
 */
RZ_IPI bool rz_core_search_shows_hit_count(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core, false);
	// the count is redrawn in place, so it is only useful on a terminal
	const char *show_progress = rz_config_get(core->config, "search.show_progress");
	return rz_cons_is_interactive(core->cons) && !rz_str_is_false(show_progress) && !RZ_STR_EQ(show_progress, "intervals");
}

/**
 * \brief Sets up the search parameters according to the core IO layer and config.
 *
 * \param core The core to get the IO maps, settings and other relevant information from.
 * \param search_opts Search options to set up. Only fields to search behavior will be set (max_threads, max hits). Can be NULL.
 *
 * \return The boundaries to search in. Or NULL in case of failure.
 */
RZ_API RZ_OWN RzList /*<RzIOMap *>*/ *rz_core_setup_io_search_parameters(RzCore *core, RZ_NULLABLE RZ_OUT RzSearchOpt *search_opts) {
	rz_return_val_if_fail(core && core->io && core->config, NULL);
	RzList *boundaries = NULL;

	if (!core->io) {
		RZ_LOG_ERROR("core: RzIO is not available.\n");
		return NULL;
	}

	boundaries = rz_core_get_boundaries_select(core, "search.from", "search.to", "search.in");
	if (!boundaries || rz_list_empty(boundaries)) {
		ut64 from = rz_config_get_i(core->config, "search.from");
		ut64 to = rz_config_get_i(core->config, "search.to");
		if (!boundaries) {
			RZ_LOG_ERROR("Failed to initialize boundaries within [0x%" PFMT64x ", 0x%" PFMT64x "].\n", from, to);
		} else {
			RZ_LOG_ERROR("The range [0x%" PFMT64x ", 0x%" PFMT64x "] doesn't overlap with a mapped memory region or\n"
				     "the region is not included in search.in.\n",
				from, to);
		}
		goto fail;
	}

	if (search_opts) {
		// Set search options known by core.
		ut32 max_threads = rz_th_max_threads(rz_config_get_i(core->config, "search.max_threads"));
		ut32 max_hits = rz_config_get_i(core->config, "search.maxhits");
		const char *show_progress = rz_config_get(core->config, "search.show_progress");
		if (!(rz_search_opt_set_max_threads(search_opts, max_threads) &&
			    rz_search_opt_set_max_hits(search_opts, max_hits) &&
			    rz_search_opt_set_show_progress_from_str(search_opts, show_progress))) {
			RZ_LOG_ERROR("core: Failed to setup search options.\n");
			goto fail;
		}
		if (rz_search_opt_get_show_progress(search_opts) == RZ_SEARCH_PROGRESS_NUM_HITS && !rz_core_search_shows_hit_count(core)) {
			rz_search_opt_set_show_progress(search_opts, RZ_SEARCH_PROGRESS_DISABLED);
		}

		RzSearchFindOpt *fopts = rz_core_setup_default_search_find_opts(core);
		if (!fopts) {
			RZ_LOG_ERROR("Failed setup find options.\n");
			goto fail;
		}
		rz_search_opt_set_find_options(search_opts, fopts);
	}

	return boundaries;
fail:
	rz_list_free(boundaries);
	return NULL;
}

static RzList /*<RzSearchHit *>*/ *perform_search_on_core_io(RzCore *core, RZ_BORROW RzSearchOpt *search_opts, RZ_BORROW RzList /*<RzIOMap *>*/ *boundaries, RZ_BORROW RzSearchCollection *collection) {
	RzList *hits = NULL;

	hits = rz_search_on_io(search_opts, collection, core->io, boundaries);
	if (!hits) {
		ut64 from = rz_config_get_i(core->config, "search.from");
		ut64 to = rz_config_get_i(core->config, "search.to");
		RZ_LOG_ERROR("core: Failed to search within [0x%" PFMT64x ", 0x%" PFMT64x "].\n", from, to);
	}
	return hits;
}

static RzSearchOpt *default_search_options(RzCore *core) {
	RzSearchOpt *def_options = rz_search_opt_new();
	if (!def_options) {
		RZ_LOG_ERROR("search: Failed to allocate search options.\n");
		return NULL;
	} else if (!rz_search_opt_set_interrupt(def_options, core->intr)) {
		RZ_LOG_ERROR("search: Failed to setup interrupt for search options.\n");
		rz_search_opt_free(def_options);
		return NULL;
	}

	return def_options;
}

/**
 * \brief      Finds a byte array in the IO layer of the given core and core configuration.
 *
 * \param      core    The RzCore core.
 * \param      opt     The search options to apply. If it is NULL a default set of options is used.
 * \param      pattern The bytes pattern to search.
 *
 * \return     On success returns a valid pointer, otherwise NULL
 */
RZ_API RZ_OWN RzList /*<RzSearchHit *>*/ *rz_core_search_bytes(RZ_NONNULL RzCore *core, RZ_BORROW RZ_NULLABLE RzSearchOpt *user_opts, RZ_NONNULL RZ_OWN RzSearchBytesPattern *pattern) {
	rz_return_val_if_fail(core && core->config && pattern, NULL);
	if (rz_search_bytes_pattern_len(pattern) == 0) {
		RZ_LOG_ERROR("core: Cannot search for byte pattern if 'length' == 0.\n");
		rz_search_bytes_pattern_free(pattern);
		return NULL;
	}

	RzList *hits = NULL;
	RzList *boundaries = NULL;
	RzSearchOpt *search_opts = NULL;

	RzSearchCollection *collection = rz_search_collection_bytes();
	if (!collection ||
		!rz_search_collection_bytes_add_pattern(collection, pattern)) {
		RZ_LOG_ERROR("core: Failed to initialize search collection.\n");
		rz_search_bytes_pattern_free(pattern);
		goto quit;
	}

	if (!user_opts) {
		// override user_opts with default one
		user_opts = search_opts = default_search_options(core);
		if (!search_opts) {
			goto quit;
		}
	}

	boundaries = rz_core_setup_io_search_parameters(core, user_opts);
	if (!boundaries) {
		RZ_LOG_ERROR("core: Setting up search from core failed.\n");
		goto quit;
	}

	if (!rz_search_opt_set_chunk_size(user_opts, rz_search_bytes_pattern_len(pattern))) {
		RZ_LOG_ERROR("search: Failed to update chunk size in the search options.\n");
		goto quit;
	}

	hits = perform_search_on_core_io(core, user_opts, boundaries, collection);

quit:
	rz_list_free(boundaries);
	rz_search_opt_free(search_opts);
	rz_search_collection_free(collection);
	return hits;
}

/**
 * \brief      Finds a value ranges in the IO layer of the given core and core configuration.
 *
 * \param      core    The RzCore core.
 * \param      opt     The search options to apply. If it is NULL a default set of options is used.
 * \param      vranges The value ranges to search.
 *
 * \return     On success returns a valid pointer, otherwise NULL
 */
RZ_API RZ_OWN RzList /*<RzSearchHit *>*/ *rz_core_search_values(RZ_NONNULL RzCore *core, RZ_BORROW RZ_NULLABLE RzSearchOpt *user_opts, RZ_NONNULL RZ_OWN RzVector /*<RzSearchValueRange>*/ *vranges) {
	rz_return_val_if_fail(core && core->config && vranges, NULL);
	if (rz_vector_empty(vranges)) {
		RZ_LOG_ERROR("core: No value ranges to search.\n");
		rz_vector_free(vranges);
		return NULL;
	}

	RzList *hits = NULL;
	RzList *boundaries = NULL;
	RzSearchOpt *search_opts = NULL;

	RzSearchCollection *collection = rz_search_collection_values();
	if (!collection ||
		!rz_search_collection_values_add(collection, vranges)) {
		RZ_LOG_ERROR("core: Failed to initialize search collection.\n");
		goto quit;
	}

	if (!user_opts) {
		// override user_opts with default one
		user_opts = search_opts = default_search_options(core);
		if (!search_opts) {
			goto quit;
		}
	}

	boundaries = rz_core_setup_io_search_parameters(core, user_opts);
	if (!boundaries) {
		RZ_LOG_ERROR("core: Setting up search from core failed.\n");
		goto quit;
	}

	if (!rz_search_opt_set_chunk_size(user_opts, RZ_SEARCH_VALUE_SEARCH_MAX_WIDTH)) {
		RZ_LOG_ERROR("search: Failed to update chunk size in the search options.\n");
		goto quit;
	}

	hits = perform_search_on_core_io(core, user_opts, boundaries, collection);

quit:
	rz_list_free(boundaries);
	rz_search_opt_free(search_opts);
	rz_search_collection_free(collection);
	return hits;
}

/**
 * \brief      Finds a string within the `search.in` boundaries.
 *
 * \param      core            The RzCore core.
 * \param      opt             The search options to apply. If NULL, a default set of options is used.
 * \param[in]  re_pattern      The regex pattern to search.
 * \param[in]  re_pattern_len  The length of \p re_pattern if it is a literal, 0 otherwise.
 * \param[in]  flags           The regex flags to the \p re_pattern.
 * \param[in]  expected        The expected encoding.
 *
 * \return     On success returns a valid pointer to a list of search hits, otherwise NULL.
 */
RZ_API RZ_OWN RzList /*<RzSearchHit *>*/ *rz_core_search_string(RZ_NONNULL RzCore *core, RZ_BORROW RZ_NONNULL RzSearchOpt *user_opts, RZ_NONNULL const char *re_pattern, size_t re_pattern_len, RzRegexFlags cflags, RzStrEnc encoding) {
	rz_return_val_if_fail(core && user_opts && re_pattern, NULL);

	if (RZ_STR_ISEMPTY(re_pattern)) {
		RZ_LOG_ERROR("core: invalid string: empty string.\n");
		return NULL;
	}
	if (strlen(re_pattern) >= core->bin->str_search_cfg.max_length) {
		RZ_LOG_ERROR("core: String to search is larger then search.str.max_length.\n");
		return NULL;
	}

	// Copy RzUtilStrScanOptions from RzBin
	RzUtilStrScanOptions scan_opt = {
		// buf_size is effectively the maximum string length.
		// Gets renamed with the refactor.
		.max_str_length = core->bin->str_search_cfg.max_length,
		.min_str_length = RZ_MAX(re_pattern_len, core->bin->str_search_cfg.min_length),
		.prefer_big_endian = rz_asm_is_big_endian_set(core->rasm),
		.check_ascii_freq = core->bin->str_search_cfg.check_ascii_freq,
		.user_unprintable = core->bin->str_search_cfg.user_unprintable,
	};

	RzList *hits = NULL;
	RzList *boundaries = NULL;
	RzSearchOpt *search_opts = NULL;
	RzSearchCollection *collection = NULL;

	if (!user_opts) {
		// override user_opts with default one
		user_opts = search_opts = default_search_options(core);
		if (!search_opts) {
			goto quit;
		}
	}

	boundaries = rz_core_setup_io_search_parameters(core, user_opts);
	if (!boundaries) {
		RZ_LOG_ERROR("core: Setting up search from core failed.\n");
		goto quit;
	}
	if (!rz_search_opt_set_chunk_size(user_opts, scan_opt.max_str_length)) {
		RZ_LOG_ERROR("search: Failed to update chunk size in the search options.\n");
		goto quit;
	}

	size_t match_alignment = rz_search_find_opt_get_alignment(rz_search_opt_get_find_options(user_opts));
	collection = rz_search_collection_strings(&scan_opt, rz_search_opt_get_max_threads(user_opts));
	if (!collection ||
		!rz_search_collection_string_add(collection, re_pattern, cflags, match_alignment, encoding)) {
		rz_search_collection_free(collection);
		rz_list_free(boundaries);
		RZ_LOG_ERROR("core: Failed to initialize search collection.\n");
		return NULL;
	}

	rz_search_collection_strings_check_config_improvements(
		collection, boundaries, user_opts, &scan_opt, true);

	hits = perform_search_on_core_io(core, user_opts, boundaries, collection);

quit:
	rz_list_free(boundaries);
	rz_search_opt_free(search_opts);
	rz_search_collection_free(collection);
	return hits;
}

/**
 * \brief      Finds a cryptographic material in the IO layer of the given core and core configuration.
 *
 * \param      core The RzCore core.
 * \param      opt  The search options to apply. If it is NULL a default set of options is used.
 * \param      type The cryptographic material type (if invalid, the search will be performed on all materials).
 *
 * \return     On success returns a pointer to the search hits, otherwise NULL
 */
RZ_API RZ_OWN RzList /*<RzSearchHit *>*/ *rz_core_search_cryptographic_material(
	RZ_NONNULL RzCore *core,
	RZ_BORROW RZ_NULLABLE RzSearchOpt *user_opts,
	RzSearchCollectionCryptographicType type) {
	rz_return_val_if_fail(core && core->config, NULL);

	RzList *hits = NULL;
	RzList *boundaries = NULL;
	RzSearchOpt *search_opts = NULL;

	RzSearchCollection *collection = rz_search_collection_cryptographic();
	if (!collection) {
		return NULL;
	}

	if (!rz_search_collection_cryptographic_add(collection, type)) {
		goto quit;
	}

	if (!user_opts) {
		// override user_opts with default one
		user_opts = search_opts = default_search_options(core);
		if (!search_opts) {
			goto quit;
		}
	}

	if (!rz_search_opt_set_chunk_size(user_opts, rz_search_cryptographic_get_element_size(collection))) {
		RZ_LOG_ERROR("search: Failed to update chunk size in the search options.\n");
		goto quit;
	}

	boundaries = rz_core_setup_io_search_parameters(core, user_opts);
	if (!boundaries) {
		RZ_LOG_ERROR("core: Setting up search from core failed.\n");
		goto quit;
	}

	hits = perform_search_on_core_io(core, user_opts, boundaries, collection);

quit:
	rz_list_free(boundaries);
	rz_search_opt_free(search_opts);
	rz_search_collection_free(collection);
	return hits;
}

/**
 * \brief      Finds a hash material in the IO layer of the given core and core configuration.
 *
 * \param      core The RzCore core.
 * \param      opt  The search options to apply. If it is NULL a default set of options is used.
 * \param      data Optional additional search data. Some crytpographic searches require additional data (e.g. entropy search).
 *
 * \return     On success returns a pointer to the search hits, otherwise NULL
 */
RZ_API RZ_OWN RzList /*<RzSearchHit *>*/ *rz_core_search_hash(
	RZ_NONNULL RzCore *core,
	RZ_BORROW RZ_NULLABLE RzSearchOpt *user_opts,
	RZ_NONNULL const char *algo_name,
	RZ_NONNULL const char *expected_digits,
	ut64 block_size) {
	rz_return_val_if_fail(core && core->config && core->hash, NULL);

	RzList *hits = NULL;
	RzList *boundaries = NULL;
	RzSearchOpt *search_opts = NULL;

	RzSearchCollection *collection = rz_search_collection_hash();
	if (!collection) {
		return NULL;
	}

	if (!rz_search_collection_hash_add(collection, core->hash, algo_name, expected_digits, block_size)) {
		goto quit;
	}

	if (!user_opts) {
		// override user_opts with default one
		user_opts = search_opts = default_search_options(core);
		if (!search_opts) {
			goto quit;
		}
	}

	if (!rz_search_opt_set_chunk_size(user_opts, rz_search_hash_get_element_size(collection))) {
		RZ_LOG_ERROR("search: Failed to update chunk size in the search options.\n");
		goto quit;
	}

	boundaries = rz_core_setup_io_search_parameters(core, user_opts);
	if (!boundaries) {
		RZ_LOG_ERROR("core: Setting up search from core failed.\n");
		goto quit;
	}

	hits = perform_search_on_core_io(core, user_opts, boundaries, collection);

quit:
	rz_list_free(boundaries);
	rz_search_opt_free(search_opts);
	rz_search_collection_free(collection);
	return hits;
}

/**
 * \brief      Finds a hash material in the IO layer of the given core and core configuration.
 *
 * \param      core The RzCore core.
 * \param      opt  The search options to apply. If it is NULL a default set of options is used.
 * \param      data Optional additional search data. Some crytpographic searches require additional data (e.g. entropy search).
 *
 * \return     On success returns a pointer to the search hits, otherwise NULL
 */
RZ_API RZ_OWN RzList /*<RzSearchHit *>*/ *rz_core_search_entropy(
	RZ_NONNULL RzCore *core,
	RZ_BORROW RZ_NULLABLE RzSearchOpt *user_opts,
	bool fractional,
	double min_inclusive_limit,
	double max_inclusive_limit,
	ut64 block_size) {
	rz_return_val_if_fail(core && core->config && core->hash, NULL);

	RzList *hits = NULL;
	RzList *boundaries = NULL;
	RzSearchOpt *search_opts = NULL;

	RzSearchCollection *collection = rz_search_collection_entropy(core->hash);
	if (!collection) {
		return NULL;
	}

	if (!rz_search_collection_entropy_add(collection, fractional, min_inclusive_limit, max_inclusive_limit, block_size)) {
		goto quit;
	}

	if (!user_opts) {
		// override user_opts with default one
		user_opts = search_opts = default_search_options(core);
		if (!search_opts) {
			goto quit;
		}
	}

	if (!rz_search_opt_set_chunk_size(user_opts, block_size)) {
		RZ_LOG_ERROR("search: Failed to update chunk size in the search options.\n");
		goto quit;
	}

	boundaries = rz_core_setup_io_search_parameters(core, user_opts);
	if (!boundaries) {
		RZ_LOG_ERROR("core: Setting up search from core failed.\n");
		goto quit;
	}

	hits = perform_search_on_core_io(core, user_opts, boundaries, collection);

quit:
	rz_list_free(boundaries);
	rz_search_opt_free(search_opts);
	rz_search_collection_free(collection);
	return hits;
}

/**
 * \brief Searches magics defined in \p magic_dir.
 *
 * \param core The core to use.
 * \param user_opts User defined search options. If NULL defaults are used.
 * \param magic_dir The directory or file with magics to search for. If NULL, the directory from 'dir.magic' is used.
 *
 * \return A list of search hits or NULL in case of failure.
 */
RZ_API RZ_OWN RzList /*<RzSearchHit *>*/ *rz_core_search_magic(RZ_NONNULL RzCore *core, RZ_BORROW RZ_NULLABLE RzSearchOpt *user_opts, RZ_NULLABLE const char *magic_dir) {
	rz_return_val_if_fail(core && core->config, NULL);
	RzList *hits = NULL;
	RzList *boundaries = NULL;
	RzSearchOpt *search_opts = NULL;
	if (!magic_dir) {
		magic_dir = rz_config_get(core->config, "dir.magic");
	}

	RzSearchCollection *collection = rz_search_collection_magic(magic_dir);
	if (!collection) {
		return NULL;
	}

	if (!user_opts) {
		// override user_opts with default one
		user_opts = search_opts = default_search_options(core);
		if (!search_opts) {
			goto quit;
		}
	}

	if (!rz_search_opt_set_chunk_size(user_opts, RZ_MAGIC_BUF_SIZE)) {
		RZ_LOG_ERROR("search: Failed to update chunk size in the search options.\n");
		goto quit;
	}

	boundaries = rz_core_setup_io_search_parameters(core, user_opts);
	if (!boundaries) {
		RZ_LOG_ERROR("core: Setting up search from core failed.\n");
		goto quit;
	}

	hits = perform_search_on_core_io(core, user_opts, boundaries, collection);

quit:
	rz_list_free(boundaries);
	rz_search_opt_free(search_opts);
	rz_search_collection_free(collection);
	return hits;
}

/// Instructions decoded to resynchronize at the start of a window (linear mode), as a multiple of the max instruction size.
#define ASM_SEARCH_WARMUP_INSNS 16

typedef struct {
	RzAsm *rasm; ///< Private disassembler, rz_asm_set_pc() mutates it.
	RzRegexMulti *regex; ///< Private clone of the compiled pattern (JIT state is per thread).
} AsmSearchWorker;

typedef struct {
	RzThreadQueue /*<AsmSearchWorker *>*/ *workers; ///< Idle workers. Popping waits until one is returned.
	bool linear; ///< Decode instruction by instruction instead of at every aligned offset.
	ut64 warmup; ///< Linear mode: bytes at the start of a window that are decoded only to resynchronize.
	RzList /*<ut64 *>*/ *map_starts; ///< Start of every searched map. Decoding there is always in sync.
} AsmSearchCtx;

static void asm_search_worker_free(AsmSearchWorker *w) {
	if (!w) {
		return;
	}
	rz_asm_free(w->rasm);
	rz_regex_free_multi_clone(w->regex);
	free(w);
}

static AsmSearchWorker *asm_search_worker_new(const RzAsm *src, RzRegexMulti *regex) {
	AsmSearchWorker *w = RZ_NEW0(AsmSearchWorker);
	if (!w) {
		return NULL;
	}
	w->rasm = rz_asm_new();
	w->regex = rz_regex_multi_clone(regex, true);
	if (!w->rasm || !w->regex || !rz_asm_plugin_current(src) || !rz_asm_use(w->rasm, rz_asm_plugin_current(src)->name)) {
		asm_search_worker_free(w);
		return NULL;
	}
	// Same configuration as the core's disassembler.
	rz_asm_set_bits(w->rasm, rz_asm_get_bits(src));
	const char *cpu = rz_asm_get_cpu(src);
	if (cpu) {
		rz_asm_set_cpu(w->rasm, cpu);
	}
	rz_asm_set_features(w->rasm, rz_asm_get_features(src));
	rz_asm_set_platforms(w->rasm, rz_asm_get_platforms(src));
	rz_asm_set_syntax(w->rasm, rz_asm_get_syntax(src));
	rz_asm_set_big_endian(w->rasm, rz_asm_is_big_endian_set(src));
	rz_asm_set_pseudo(w->rasm, rz_asm_get_pseudo(src));
	rz_asm_set_utf8(w->rasm, rz_asm_get_utf8(src));
	rz_asm_set_pc_align(w->rasm, rz_asm_get_pc_align(src));
	rz_asm_set_segment_granularity(w->rasm, rz_asm_get_segment_granularity(src));
	rz_asm_set_invalid_as_hex_flag(w->rasm, rz_asm_get_invalid_as_hex_flag(src));
	rz_asm_set_show_immediate_hashtag(w->rasm, rz_asm_get_show_immediate_hashtag(src));
	return w;
}

static bool asm_search_is_empty(void *user) {
	AsmSearchCtx *ctx = (AsmSearchCtx *)user;
	return !ctx || !ctx->workers;
}

static void asm_search_ctx_free(void *user) {
	AsmSearchCtx *ctx = (AsmSearchCtx *)user;
	if (!ctx) {
		return;
	}
	rz_th_queue_free(ctx->workers);
	rz_list_free(ctx->map_starts);
	free(ctx);
}

static bool asm_search_is_map_start(const AsmSearchCtx *ctx, ut64 address) {
	RzListIter *it;
	ut64 *start;
	rz_list_foreach (ctx->map_starts, it, start) {
		if (*start == address) {
			return true;
		}
	}
	return false;
}

static bool asm_search_find(RzSearchFindOpt *fopts, void *user, ut64 address, const RzBuffer *buffer,
	RZ_OUT RzThreadQueue /*<RzSearchHit *>*/ *hits, RZ_OUT size_t *n_hits) {
	AsmSearchCtx *ctx = (AsmSearchCtx *)user;
	ut64 size = 0;
	const ut8 *bytes = rz_buf_get_whole_hot_paths((RzBuffer *)buffer, &size);
	void *data = NULL;
	if (!bytes || !rz_th_queue_pop(ctx->workers, false, &data) || !data) {
		return false;
	}
	AsmSearchWorker *w = (AsmSearchWorker *)data;
	const ut64 align = RZ_MAX(1, rz_search_find_opt_get_alignment(fopts));
	bool ok = true;
	// A window can start in the middle of an instruction. In linear mode the decoder needs a few
	// instructions to resynchronize, so hits in that prefix are left to the previous window,
	// which decodes through the boundary (the windows overlap). Only a map start is trusted.
	const ut64 skip = (ctx->linear && !asm_search_is_map_start(ctx, address)) ? ctx->warmup : 0;

	// Start at the first aligned address.
	ut64 i = (align - (address % align)) % align;
	while (ok && i < size) {
		RzAsmOp op = { 0 };
		rz_asm_set_pc(w->rasm, address + i);
		int len = rz_asm_disassemble(w->rasm, &op, bytes + i, (int)RZ_MIN(size - i, (ut64)INT_MAX));
		const char *text = len > 0 ? rz_asm_op_get_asm(&op) : NULL;
		if (RZ_STR_ISNOTEMPTY(text)) {
			RzPVector *matches = rz_regex_match_all_multi(w->regex, (const ut8 *)text, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT);
			bool matched = i >= skip && matches && !rz_pvector_empty(matches);
			rz_pvector_free(matches);
			if (matched) {
				RzSearchHit *hit = rz_search_hit_new("asm", address + i, len, rz_search_hit_detail_string_new(text));
				if (!hit) {
					ok = false;
				} else if (!rz_th_queue_push(hits, hit, true)) {
					rz_search_hit_free(hit);
					ok = false;
				} else {
					(*n_hits)++;
				}
			}
		}
		rz_asm_op_fini(&op);
		i += (ctx->linear && len > 0) ? (ut64)len : align;
	}
	if (!rz_th_queue_push(ctx->workers, w, true)) {
		asm_search_worker_free(w);
		ok = false;
	}
	return ok;
}

static int asm_hit_cmp(const void *a, const void *b, void *user) {
	const RzSearchHit *x = a;
	const RzSearchHit *y = b;
	return x->address < y->address ? -1 : (x->address > y->address ? 1 : 0);
}

/**
 * \brief Disassembles the search ranges and returns the instructions matching the given regex.
 *
 * \param core The RzCore core.
 * \param user_opts The search options. If NULL, a default set is used.
 * \param regex_pattern The extended regex matched against the disassembly text of each instruction.
 *
 * \return The hits (address, size and disassembly as detail), or NULL in case of failure.
 */
RZ_API RZ_OWN RzList /*<RzSearchHit *>*/ *rz_core_search_asm(RZ_NONNULL RzCore *core, RZ_BORROW RZ_NULLABLE RzSearchOpt *user_opts, RZ_NONNULL const char *regex_pattern) {
	rz_return_val_if_fail(core && core->rasm && core->config && regex_pattern, NULL);
	RzList *hits = NULL;
	RzList *boundaries = NULL;
	RzSearchOpt *search_opts = NULL;
	RzSearchCollection *collection = NULL;
	AsmSearchCtx *ctx = NULL;

	if (!rz_asm_plugin_current(core->rasm)) {
		RZ_LOG_ERROR("core: no assembler plugin is selected.\n");
		return NULL;
	}
	RzRegexMulti *regex = rz_regex_new_multi(regex_pattern, RZ_REGEX_EXTENDED, RZ_REGEX_DEFAULT, RZ_REGEX_UTF8);
	if (!regex) {
		RZ_LOG_ERROR("core: failed to compile the regex '%s'.\n", regex_pattern);
		return NULL;
	}
	if (!user_opts) {
		user_opts = search_opts = default_search_options(core);
		if (!search_opts) {
			goto quit;
		}
	}
	boundaries = rz_core_setup_io_search_parameters(core, user_opts);
	if (!boundaries) {
		RZ_LOG_ERROR("core: Setting up search from core failed.\n");
		goto quit;
	}

	// The window overlap must cover the longest instruction.
	int max_op = rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_MAX_OP_SIZE);
	if (max_op < 1) {
		max_op = 16;
	}
	const bool linear = RZ_STR_EQ(rz_config_get(core->config, "search.asm.offset"), "linear");
	// Linear: the overlap holds the warm-up of the next window plus as much again,
	// so the previous window never decodes a truncated instruction inside the warm-up.
	const ut64 warmup = (ut64)max_op * ASM_SEARCH_WARMUP_INSNS;
	if (!rz_search_opt_set_chunk_size(user_opts, linear ? warmup * 2 : (ut64)max_op)) {
		RZ_LOG_ERROR("search: Failed to update chunk size in the search options.\n");
		goto quit;
	}

	ctx = RZ_NEW0(AsmSearchCtx);
	if (!ctx) {
		goto quit;
	}
	ctx->linear = linear;
	ctx->warmup = warmup;
	ctx->map_starts = rz_list_newf(free);
	if (!ctx->map_starts) {
		goto quit;
	}
	RzListIter *mit;
	RzIOMap *map;
	rz_list_foreach (boundaries, mit, map) {
		ut64 *start = RZ_NEW(ut64);
		if (!start) {
			goto quit;
		}
		*start = map->itv.addr;
		rz_list_append(ctx->map_starts, start);
	}
	ctx->workers = rz_th_queue_new(RZ_THREAD_QUEUE_UNLIMITED, (RzListFree)asm_search_worker_free);
	if (!ctx->workers) {
		goto quit;
	}
	// All workers are created here, on this thread. Plugin init() never runs concurrently.
	size_t n_workers = RZ_MAX(1, rz_search_opt_get_max_threads(user_opts));
	for (size_t k = 0; k < n_workers; k++) {
		AsmSearchWorker *w = asm_search_worker_new(core->rasm, regex);
		if (!w || !rz_th_queue_push(ctx->workers, w, true)) {
			RZ_LOG_ERROR("core: failed to create the disassembler for a search thread.\n");
			asm_search_worker_free(w);
			goto quit;
		}
	}

	collection = rz_search_collection_new_bytes_space(asm_search_find, asm_search_is_empty, asm_search_ctx_free, ctx);
	if (!collection) {
		goto quit;
	}
	ctx = NULL; // owned by the collection now

	hits = perform_search_on_core_io(core, user_opts, boundaries, collection);
	if (hits) {
		// Neighbouring windows overlap, so the same instruction can be reported twice.
		rz_list_sort(hits, asm_hit_cmp, NULL);
		RzListIter *it, *tmp;
		RzSearchHit *hit;
		ut64 prev = UT64_MAX;
		bool first = true;
		rz_list_foreach_safe (hits, it, tmp, hit) {
			if (!first && hit->address == prev) {
				rz_list_delete(hits, it);
				continue;
			}
			first = false;
			prev = hit->address;
		}
	}

quit:
	asm_search_ctx_free(ctx);
	rz_regex_free_multi(regex);
	rz_list_free(boundaries);
	rz_search_opt_free(search_opts);
	rz_search_collection_free(collection);
	return hits;
}
