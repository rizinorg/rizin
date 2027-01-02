// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_core.h>
#include "../../librz/bin/format/java/jar.h"
#include "../unit/minunit.h"

/**
 * \brief Verify bin_jar rejects all non-JAR ZIP test fixtures under bins/zip/.
 */
static bool test_jar_rejects_plain_zip_fixtures(void) {
	const char *non_jar_zips[] = {
		"bins/zip/standard.zip",
		"bins/zip/wrongCDSize.zip",
		"bins/zip/noCDname.zip",
		"bins/zip/incorrectCDsize.zip",
		"bins/zip/diffname.zip",
		"bins/zip/noFRname.zip",
		"bins/zip/extrafields.zip",
		"bins/zip/appdata.zip",
		"bins/zip/wrongEoCDoffset.zip",
		"bins/zip/comments.zip",
		"bins/zip/CDinFN.zip",
		"bins/zip/FRinDECMT.zip",
		"bins/zip/dupeEOCD.zip",
		"bins/zip/EOCD(CHD(LFH)).zip",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(non_jar_zips); ++i) {
		size_t sz = 0;
		ut8 *data = (ut8 *)rz_file_slurp(non_jar_zips[i], &sz);
		mu_assert_notnull(data, "failed to slurp non-JAR zip fixture");
		RzBuffer *buf = rz_buf_new_with_pointers(data, sz, true);
		mu_assert_notnull(buf, "buf created");
		mu_assert_false(rz_bin_jar_check_buffer(buf), "non-JAR zip fixture must not match bin_jar");
		rz_buf_free(buf);
	}
	mu_end;
}

/**
 * \brief Verify opening bins/java/example.zip directly via RzCore loads the jar plugin
 *        and runs aaa without errors.
 */
static bool test_jar_open_example_zip(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new failed");
	RzCoreFile *fh = rz_core_file_open(core, "bins/java/example.zip", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "failed to open bins/java/example.zip");
	mu_assert_true(rz_core_bin_load(core, "bins/java/example.zip", UT64_MAX), "rz_core_bin_load failed");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "cur binfile missing");
	mu_assert_notnull(bf->o, "cur bin object missing");
	mu_assert_streq(bf->o->plugin->name, "jar", "bins/java/example.zip loaded with jar plugin");
	mu_assert_eq(rz_pvector_len(bf->o->classes), 1, "1 class inside example.zip");

	rz_core_analysis_all(core);
	RzList *fcns = rz_analysis_function_list(core->analysis);
	mu_assert_true(rz_list_length(fcns) >= 1, "at least one method analyzed inside example.zip");

	rz_core_free(core);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_jar_rejects_plain_zip_fixtures);
	mu_run_test(test_jar_open_example_zip);
	return tests_passed != tests_run;
}

mu_main(all_tests)
