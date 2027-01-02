// SPDX-FileCopyrightText: 2015 Jeffrey Crowell <crowell@bu.edu>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_basefind.h>
#include "../unit/minunit.h"

static void basefind_options_set_valid(RzBaseFindOpt *options) {
	options->start_address = 0;
	options->end_address = 4096;
	options->pointer_size = 32;
	options->min_score = 1;
	options->min_string_len = 10;
	options->alignment = RZ_BASEFIND_BASE_ALIGNMENT;
	options->max_threads = 1;
	options->callback = NULL;
	options->user = NULL;
}

static bool test_basefind_callback_false(const RzBaseFindThreadInfo *th_info, void *user) {
	return false;
}

static bool test_basefind_callback_true(const RzBaseFindThreadInfo *th_info, void *user) {
	return true;
}

int test_rz_basefind_with_callbacks(void) {
	RzBaseFindOpt options;
	RzList *result = NULL;
	RzCore *core = rz_core_new();
	rz_core_file_open_load(core, "bins/firmware/stm32f103-dapboot-v1.20-bluepill.bin", 0, RZ_PERM_R, false);

	// test_basefind_callback_true
	basefind_options_set_valid(&options);
	options.callback = test_basefind_callback_true;
	result = rz_basefind(core, &options);
	mu_assert_notnull(result, "valid callback (true)");
	rz_list_free(result);

	// test_basefind_callback_false
	basefind_options_set_valid(&options);
	options.callback = test_basefind_callback_false;
	result = rz_basefind(core, &options);
	mu_assert_notnull(result, "valid callback (false)");
	rz_list_free(result);

	rz_core_free(core);
	mu_end;
}

int test_rz_basefind_no_callback(void) {
	RzBaseFindOpt options;
	RzList *result = NULL;
	RzCore *core = rz_core_new();
	rz_core_file_open_load(core, "bins/firmware/stm32f103-dapboot-v1.20-bluepill.bin", 0, RZ_PERM_R, false);

	// valid configuration
	basefind_options_set_valid(&options);
	result = rz_basefind(core, &options);
	mu_assert_notnull(result, "valid pointer_size 32");
	rz_list_free(result);

	// valid configuration
	basefind_options_set_valid(&options);
	options.pointer_size = 64;
	result = rz_basefind(core, &options);
	mu_assert_notnull(result, "valid pointer_size 64");
	rz_list_free(result);

	// pointer_size
	basefind_options_set_valid(&options);
	options.pointer_size = 77;
	result = rz_basefind(core, &options);
	mu_assert_null(result, "invalid pointer_size");

	// min_score
	basefind_options_set_valid(&options);
	options.min_score = 0;
	result = rz_basefind(core, &options);
	mu_assert_null(result, "invalid min_score");

	// min_string_len
	basefind_options_set_valid(&options);
	options.min_string_len = 0;
	result = rz_basefind(core, &options);
	mu_assert_null(result, "invalid min_string_len");

	// alignment
	basefind_options_set_valid(&options);
	options.alignment = 0;
	result = rz_basefind(core, &options);
	mu_assert_null(result, "invalid alignment");

	// start == end
	basefind_options_set_valid(&options);
	options.start_address = 0x1111;
	options.end_address = 0x1111;
	result = rz_basefind(core, &options);
	mu_assert_null(result, "invalid address (start == end).");

	// start > end
	basefind_options_set_valid(&options);
	options.start_address = 0x1111;
	options.end_address = 0x77;
	result = rz_basefind(core, &options);
	mu_assert_null(result, "invalid address (start > end).");

	rz_core_free(core);
	mu_end;
}

int test_rz_basefind_no_core_load(void) {
	RzBaseFindOpt options;
	RzList *result = NULL;
	RzCore *core = rz_core_new();

	rz_io_open(core->io, "bins/firmware/stm32f103-dapboot-v1.20-bluepill.bin", RZ_PERM_R, 0);
	basefind_options_set_valid(&options);
	result = rz_basefind(core, &options);
	mu_assert_null(result, "file not loaded via core");
	rz_core_free(core);

	// opened via core without loading its binary information (i.e. rizin -n).
	core = rz_core_new();
	mu_assert_notnull(rz_core_file_open(core, "bins/firmware/stm32f103-dapboot-v1.20-bluepill.bin", RZ_PERM_R, 0), "open without binary information");
	mu_assert_null(rz_bin_cur(core->bin), "no binary file");
	result = rz_basefind(core, &options);
	mu_assert_null(result, "no binary file loaded");
	rz_core_free(core);
	mu_end;
}

static bool basefind_scores_equal(const RzList /*<RzBaseFindScore *>*/ *a, const RzList /*<RzBaseFindScore *>*/ *b) {
	if (rz_list_length(a) != rz_list_length(b)) {
		return false;
	}
	for (ut32 i = 0; i < rz_list_length(a); i++) {
		const RzBaseFindScore *sa = rz_list_get_n(a, i);
		const RzBaseFindScore *sb = rz_list_get_n(b, i);
		if (sa->candidate != sb->candidate || sa->score != sb->score) {
			return false;
		}
	}
	return true;
}

typedef struct {
	ut64 start; ///< start address of the search
	ut64 end; ///< end address of the search
	bool valid; ///< false when a thread interval is unaligned or out of the search range
} BaseFindIntervals;

static bool test_basefind_callback_intervals(const RzBaseFindThreadInfo *th_info, void *user) {
	BaseFindIntervals *intervals = user;
	if (th_info->begin_address % RZ_BASEFIND_BASE_ALIGNMENT ||
		th_info->begin_address < intervals->start ||
		th_info->begin_address >= th_info->end_address ||
		th_info->end_address > intervals->end) {
		intervals->valid = false;
	}
	return true;
}

int test_rz_basefind_threads(void) {
	// the number of candidates (0xa000) is not a multiple of these thread counts.
	static const RzThreadNCores threads[] = { 3, 7, 13 };
	RzBaseFindOpt options;
	RzListIter *it = NULL;
	RzBaseFindScore *score = NULL;
	RzCore *core = rz_core_new();
	rz_core_file_open_load(core, "bins/firmware/stm32f103-dapboot-v1.20-bluepill.bin", 0, RZ_PERM_R, false);

	basefind_options_set_valid(&options);
	options.start_address = 0x06000000;
	options.end_address = 0x10000000;
	RzList *expected = rz_basefind(core, &options);
	mu_assert_notnull(expected, "single thread search");
	mu_assert_eq(rz_list_length(expected), 1, "single thread candidates");
	score = rz_list_first_val(expected);
	mu_assert_eq(score->candidate, 0x08000000, "best candidate");
	mu_assert_eq(score->score, 4, "best score");

	for (size_t i = 0; i < RZ_ARRAY_SIZE(threads); i++) {
		BaseFindIntervals intervals = { options.start_address, options.end_address, true };
		options.max_threads = threads[i];
		options.callback = test_basefind_callback_intervals;
		options.user = &intervals;
		RzList *result = rz_basefind(core, &options);
		mu_assert_notnull(result, "multi thread search");
		mu_assert_true(intervals.valid, "thread intervals are aligned and within the search range");
		rz_list_foreach (result, it, score) {
			mu_assert_eq(score->candidate % RZ_BASEFIND_BASE_ALIGNMENT, 0, "candidate is aligned");
		}
		mu_assert_true(basefind_scores_equal(expected, result), "same candidates with any thread count");
		rz_list_free(result);
	}
	rz_list_free(expected);

	// more threads than candidates: 0x08000000 is the only one between start and end.
	basefind_options_set_valid(&options);
	options.start_address = 0x07ffff01;
	options.end_address = 0x08000001;
	options.max_threads = 4;
	RzList *result = rz_basefind(core, &options);
	mu_assert_notnull(result, "unaligned start address");
	mu_assert_eq(rz_list_length(result), 1, "one candidate");
	score = rz_list_first_val(result);
	mu_assert_eq(score->candidate, 0x08000000, "start address rounded up to the alignment");
	rz_list_free(result);

	// no aligned address between start and end
	basefind_options_set_valid(&options);
	options.start_address = 0x08000001;
	options.end_address = 0x08000fff;
	result = rz_basefind(core, &options);
	mu_assert_null(result, "no aligned candidate");

	// the start address rounded up overflows
	basefind_options_set_valid(&options);
	options.start_address = UT64_MAX - 1;
	options.end_address = UT64_MAX;
	result = rz_basefind(core, &options);
	mu_assert_null(result, "aligned start address overflows");

	rz_core_free(core);
	mu_end;
}

/**
 * \brief The pointers are read from the buffer of the current RzBinFile, like the strings.
 *
 * The firmware follows a 2 bytes header and its RzBinFile is the slice after the header:
 * the search must return the same scores of the firmware alone, since the words of the
 * slice are not aligned in the whole file.
 */
int test_rz_basefind_bin_file_slice(void) {
	static const ut8 header[] = { 0xaa, 0xbb };
	const char *path = "bins/firmware/stm32f103-dapboot-v1.20-bluepill.bin";
	RzBaseFindOpt options;
	basefind_options_set_valid(&options);
	options.start_address = 0x06000000;
	options.end_address = 0x10000000;

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_true(rz_core_file_open_load(core, path, 0, RZ_PERM_R, false), "open the firmware");
	RzList *expected = rz_basefind(core, &options);
	mu_assert_notnull(expected, "search in the firmware");
	rz_core_free(core);

	size_t fw_size = 0;
	ut8 *fw = (ut8 *)rz_file_slurp(path, &fw_size);
	mu_assert_notnull(fw, "read the firmware");

	core = rz_core_new();
	mu_assert_notnull(core, "core");
	char *uri = rz_str_newf("malloc://%" PFMTSZu, sizeof(header) + fw_size);
	RzCoreFile *cf = rz_core_file_open(core, uri, RZ_PERM_RW, 0);
	free(uri);
	mu_assert_notnull(cf, "open the malloc file");
	RzIODesc *desc = rz_io_desc_get(core->io, (int)cf->fd);
	mu_assert_notnull(desc, "malloc file descriptor");
	mu_assert_eq(rz_io_desc_write_at(desc, 0, header, sizeof(header)), sizeof(header), "write the header");
	mu_assert_eq(rz_io_desc_write_at(desc, sizeof(header), fw, fw_size), fw_size, "write the firmware");
	free(fw);

	RzBinOptions bin_opt;
	rz_bin_options_init(&bin_opt, (int)cf->fd, 0, sizeof(header), false);
	bin_opt.sz = fw_size;
	RzBinFile *bf = rz_bin_open_io(core->bin, &bin_opt);
	mu_assert_notnull(bf, "load the slice after the header");
	mu_assert_true(rz_bin_set_cur_binfile(core->bin, bf), "select the slice");

	RzList *result = rz_basefind(core, &options);
	mu_assert_notnull(result, "search in the slice");
	mu_assert_true(basefind_scores_equal(expected, result), "same scores of the firmware alone");

	rz_list_free(result);
	rz_list_free(expected);
	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_basefind_no_core_load);
	mu_run_test(test_rz_basefind_threads);
	mu_run_test(test_rz_basefind_bin_file_slice);
	mu_run_test(test_rz_basefind_no_callback);
	mu_run_test(test_rz_basefind_with_callbacks);
	return tests_passed != tests_run;
}

mu_main(all_tests)
