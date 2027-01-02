// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "bench_utils.h"
#include <rz_search.h>

#define BUFFER_SIZE (8 * 1024 * 1024)
#define HIT_STRIDE  (64 * 1024)

/** \brief Keep hit positions fixed and vary the frequency of the keyword's first byte. */
static bool bench_keyword(RZ_NONNULL RZ_BORROW RzTable *table, bool dense) {
	static const ut8 keyword[] = "Rizin-A!";
	RzSearch *s = rz_search_new(RZ_SEARCH_KEYWORD);
	if (!s) {
		return false;
	}
	ut8 *data = malloc(BUFFER_SIZE);
	if (!data) {
		rz_search_free(s);
		return false;
	}
	RzSearchKeyword *kw = rz_search_keyword_new(keyword, sizeof(keyword) - 1, NULL, 0, NULL);
	if (!kw || !rz_search_kw_add(s, kw)) {
		rz_search_keyword_free(kw);
		free(data);
		rz_search_free(s);
		return false;
	}
	for (size_t i = 0; i < BUFFER_SIZE; i++) {
		data[i] = dense ? keyword[0] : (ut8)i;
	}
	for (size_t i = 1; i < BUFFER_SIZE; i += HIT_STRIDE) {
		memcpy(data + i, keyword, sizeof(keyword) - 1);
	}

	const char *name = dense ? "rz_search_update: repeated first byte, 8 MiB"
				 : "rz_search_update: byte ramp, 8 MiB";
	bool ok = true;
	RZ_BENCH_RUN(name, table, 5, {
		rz_search_begin(s);
		ok &= rz_search_update(s, 0, data, BUFFER_SIZE) == BUFFER_SIZE / HIT_STRIDE;
	});
	free(data);
	rz_search_free(s);
	return ok;
}

int main(void) {
	RzTable *table = rz_table_new();
	if (!table) {
		return 1;
	}
	RZ_BENCH_TABLE_INIT(table);
	if (!bench_keyword(table, false) || !bench_keyword(table, true)) {
		eprintf("Keyword search setup or hit count check failed.\n");
		rz_table_free(table);
		return 1;
	}
	RZ_BENCH_TABLE_PRINT_AND_FREE(table);
	return 0;
}
