// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "bench_utils.h"
#include <rz_search.h>

#define BUFFER_SIZE  (8 * 1024 * 1024)
#define HIT_STRIDE   (64 * 1024)
#define DECOY_STRIDE 1024
#define MARKER_SIZE  (sizeof("Rizin-A!") - 1)
#define ITERATIONS   3

/**
 * \brief Add literal patterns and build a buffer with sparse, unaligned matches.
 *
 * The decoys have the same first and last bytes as every marker. Searching
 * for several markers per call amortizes the search cancellation timer.
 */
static RZ_OWN RzBuffer *make_search_buffer(RZ_NONNULL RZ_BORROW RzSearchCollection *col) {
	const ut8 markers[][MARKER_SIZE + 1] = {
		"Rizin-A!",
		"Rizin-B!",
		"Rizin-C!",
		"Rizin-D!",
		"Rizin-E!",
		"Rizin-F!",
		"Rizin-G!",
		"Rizin-H!",
		"Rizin-I!",
		"Rizin-J!",
		"Rizin-K!",
		"Rizin-L!",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(markers); i++) {
		ut8 *bytes = rz_new_copy(MARKER_SIZE, markers[i]);
		if (!bytes) {
			return NULL;
		}
		RzSearchBytesPattern *pat = rz_search_bytes_pattern_new(
			bytes, NULL, MARKER_SIZE, "marker", false);
		if (!pat || !rz_search_collection_bytes_add_pattern(col, pat)) {
			return NULL;
		}
	}
	ut8 *data = malloc(BUFFER_SIZE);
	if (!data) {
		return NULL;
	}
	for (size_t i = 0; i < BUFFER_SIZE; i++) {
		data[i] = (ut8)i;
	}
	for (size_t i = 0; i < BUFFER_SIZE; i += DECOY_STRIDE) {
		memcpy(data + i, "Rizin-?!", MARKER_SIZE);
	}
	for (size_t i = 0; i < BUFFER_SIZE / HIT_STRIDE; i++) {
		memcpy(data + i * HIT_STRIDE + 1, markers[i % RZ_ARRAY_SIZE(markers)], MARKER_SIZE);
	}
	return rz_buf_new_from_bytes(data, BUFFER_SIZE);
}

/** \brief Verify every match outside the timed loop. */
static bool check_hits(RZ_NULLABLE RZ_BORROW const RzList /*<RzSearchHit *>*/ *hits) {
	if (!hits || rz_list_length(hits) != BUFFER_SIZE / HIT_STRIDE) {
		return false;
	}
	RzListIter *it;
	RzSearchHit *hit;
	ut64 expected = 1;
	rz_list_foreach (hits, it, hit) {
		if (hit->address != expected || hit->size != MARKER_SIZE) {
			return false;
		}
		expected += HIT_STRIDE;
	}
	return true;
}

/** \brief Measure the keyword scan used for function preludes without the worker timer. */
static bool bench_keyword(RZ_NONNULL RzTable *table, RZ_NONNULL RzBuffer *buf) {
	ut64 size;
	const ut8 *data = rz_buf_get_whole_hot_paths(buf, &size);
	RzSearch *search = rz_search_new(RZ_SEARCH_KEYWORD);
	if (!search || !data || size != BUFFER_SIZE) {
		rz_search_free(search);
		return false;
	}
	// The absent marker forces a complete scan without timing hit allocation.
	RzSearchKeyword *kw = rz_search_keyword_new((const ut8 *)"Rizin-Z!", MARKER_SIZE, NULL, 0, NULL);
	if (!kw || !rz_search_kw_add(search, kw)) {
		rz_search_keyword_free(kw);
		rz_search_free(search);
		return false;
	}
	rz_search_begin(search);
	bool ok = true;
	RZ_BENCH_RUN("rz_search_update: absent literal, 8 MiB", table, 20, {
		ok &= rz_search_update(search, 0, data, BUFFER_SIZE) == 0;
	});
	rz_search_free(search);
	return ok;
}

/** \brief Measure the public byte search API using one search worker. */
int main(void) {
	RzTable *table = rz_table_new();
	RzSearchCollection *col = rz_search_collection_bytes();
	RzSearchOpt *opt = rz_search_opt_new();
	RzBuffer *buf = col ? make_search_buffer(col) : NULL;
	bool ok = false;
	if (!table || !buf || !opt ||
		!rz_search_opt_set_find_options(opt, rz_search_find_opt_new()) ||
		!rz_search_opt_get_find_options(opt) ||
		!rz_search_opt_set_max_threads(opt, 1) ||
		!rz_search_opt_set_chunk_size(opt, MARKER_SIZE) ||
		!rz_search_opt_set_show_progress(opt, RZ_SEARCH_PROGRESS_DISABLED)) {
		goto cleanup;
	}
	RZ_BENCH_TABLE_INIT(table);
	RzList /*<RzSearchHit *>*/ *hits[ITERATIONS];
	RZ_BENCH_RUN("rz_search_on_buffer: 12 literals, 8 MiB", table, ITERATIONS, {
		hits[i] = rz_search_on_buffer(opt, col, buf, NULL);
	});
	ok = bench_keyword(table, buf);
	for (size_t i = 0; i < ITERATIONS; i++) {
		ok &= check_hits(hits[i]);
		rz_list_free(hits[i]);
	}
cleanup:
	rz_buf_free(buf);
	rz_search_opt_free(opt);
	rz_search_collection_free(col);
	if (!ok) {
		rz_table_free(table);
		eprintf("Byte search benchmark setup or result validation failed.\n");
		return 1;
	}
	RZ_BENCH_TABLE_PRINT_AND_FREE(table);
	return 0;
}
