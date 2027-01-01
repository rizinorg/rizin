// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "minunit.h"

/**
 * The raw string search splits the file in one interval per thread, aligned
 * to RZ_BIN_STRING_SEARCH_RAW_FILE_ALIGNMENT (0x10000). The strings below
 * cross those boundaries: they must be found whole, at their real address,
 * and the result must not depend on the number of threads.
 */

#define TEST_BIN_STRINGS_FILE_SIZE (4 * RZ_BIN_STRING_SEARCH_RAW_FILE_ALIGNMENT)

typedef struct {
	ut64 paddr; ///< where the string is written
	const char *text; ///< the ASCII text of the string
	bool utf16le; ///< written as UTF-16LE instead of ASCII
} TestBinString;

static const TestBinString test_bin_strings[] = {
	{ 0x00100, "a string far from any boundary", false },
	{ 0x0fff8, "hci_event_input: QOS setup complete result", false },
	{ 0x1ffff, "this one starts one byte before the boundary", false },
	{ 0x2fff0, "wide characters across the boundary", true },
	{ 0x30100, "a string after the wide one", false },
};

/**
 * \brief Writes the strings of test_bin_strings in a zeroed buffer.
 */
static RzBuffer *test_bin_strings_buffer(void) {
	ut8 *data = RZ_NEWS0(ut8, TEST_BIN_STRINGS_FILE_SIZE);
	if (!data) {
		return NULL;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(test_bin_strings); i++) {
		const TestBinString *ts = &test_bin_strings[i];
		size_t len = strlen(ts->text);
		for (size_t j = 0; j < len; j++) {
			if (ts->utf16le) {
				data[ts->paddr + (j * 2)] = ts->text[j];
			} else {
				data[ts->paddr + j] = ts->text[j];
			}
		}
	}
	return rz_buf_new_with_pointers(data, TEST_BIN_STRINGS_FILE_SIZE, true);
}

/**
 * \brief Searches the raw strings of \p bf with \p max_threads threads, the given encoding and max region size.
 */
static RzPVector /*<RzBinString *>*/ *test_bin_strings_search(RzBinFile *bf, RzThreadNCores max_threads, RzStrEnc encoding, size_t max_region_size) {
	RzBinStringSearchOpt opt;
	rz_bin_string_search_opt_init(&opt);
	opt.max_threads = max_threads;
	opt.string_encoding = encoding;
	opt.mode = RZ_BIN_STRING_SEARCH_MODE_RAW_BINARY;
	opt.max_region_size = max_region_size;
	return rz_bin_file_strings(bf, &opt);
}

/**
 * \brief Returns true when both vectors hold the same strings, in the same order.
 */
static bool test_bin_strings_equal(const RzPVector /*<RzBinString *>*/ *a, const RzPVector /*<RzBinString *>*/ *b) {
	if (rz_pvector_len(a) != rz_pvector_len(b)) {
		return false;
	}
	for (size_t i = 0; i < rz_pvector_len(a); i++) {
		const RzBinString *sa = rz_pvector_at(a, i);
		const RzBinString *sb = rz_pvector_at(b, i);
		if (sa->paddr != sb->paddr || sa->size != sb->size || strcmp(sa->string, sb->string)) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Returns the string found at \p paddr, or NULL.
 */
static const RzBinString *test_bin_strings_find(const RzPVector /*<RzBinString *>*/ *strings, ut64 paddr) {
	void **it;
	rz_pvector_foreach (strings, it) {
		const RzBinString *bs = *it;
		if (bs->paddr == paddr) {
			return bs;
		}
	}
	return NULL;
}

static bool test_bin_strings_raw_boundaries_enc(RzStrEnc encoding, bool has_utf16le) {
	static const RzThreadNCores threads[] = { 2, 3, 4, 7 };
	RzBuffer *buf = test_bin_strings_buffer();
	mu_assert_notnull(buf, "buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	RzBinOptions bopt;
	rz_bin_options_init(&bopt, 0, 0, 0, false);
	bopt.pluginname = "any";
	bopt.filename = "raw_string_boundaries";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &bopt);
	mu_assert_notnull(bf, "raw file loaded");

	RzPVector *expected = test_bin_strings_search(bf, 1, encoding, RZ_BIN_STRING_SEARCH_MAX_REGION_SIZE);
	mu_assert_notnull(expected, "single thread search");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(test_bin_strings); i++) {
		const TestBinString *ts = &test_bin_strings[i];
		if (ts->utf16le && !has_utf16le) {
			continue;
		}
		const RzBinString *bs = test_bin_strings_find(expected, ts->paddr);
		mu_assert_notnull(bs, ts->text);
		mu_assert_streq(bs->string, ts->text, "whole string");
	}

	for (size_t i = 0; i < RZ_ARRAY_SIZE(threads); i++) {
		RzPVector *result = test_bin_strings_search(bf, threads[i], encoding, RZ_BIN_STRING_SEARCH_MAX_REGION_SIZE);
		mu_assert_notnull(result, "multi thread search");
		mu_assert_true(test_bin_strings_equal(expected, result), "same strings with any thread count");
		rz_pvector_free(result);
	}

	// a file larger than threads * max region size is split in more intervals than threads.
	for (RzThreadNCores n_threads = 1; n_threads <= 2; n_threads++) {
		RzPVector *result = test_bin_strings_search(bf, n_threads, encoding, 0x10000);
		mu_assert_notnull(result, "search with a small max region size");
		mu_assert_true(test_bin_strings_equal(expected, result), "same strings with a small max region size");
		rz_pvector_free(result);
	}

	rz_pvector_free(expected);
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static bool test_bin_strings_raw_boundaries_guess(void) {
	// the guess encoding scans the intervals with rz_scan_strings_raw()
	return test_bin_strings_raw_boundaries_enc(RZ_STRING_ENC_GUESS, true);
}

static bool test_bin_strings_raw_boundaries_8bit(void) {
	// the 8bit encoding searches the intervals with a wildcard pattern
	return test_bin_strings_raw_boundaries_enc(RZ_STRING_ENC_8BIT, false);
}

static bool all_tests(void) {
	mu_run_test(test_bin_strings_raw_boundaries_guess);
	mu_run_test(test_bin_strings_raw_boundaries_8bit);
	return tests_passed != tests_run;
}

mu_main(all_tests)
