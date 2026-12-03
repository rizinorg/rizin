// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "minunit.h"

static bool match_magic_check_buffer(RzBuffer *buf) {
	ut8 magic[4] = { 0 };
	return rz_buf_read_at(buf, 0, magic, sizeof(magic)) == sizeof(magic) &&
		!memcmp(magic, "POLY", 4);
}

static bool never_check_buffer(RzBuffer *buf) {
	(void)buf;
	return false;
}

static bool match_ext_check_filename(const char *filename) {
	return filename && rz_str_endswith(filename, ".poly");
}

static bool stub_load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	(void)bf;
	(void)obj;
	(void)buf;
	(void)sdb;
	return true;
}

static RzBinPlugin plugin_low = {
	.name = "a_low",
	.desc = "low priority match",
	.license = "LGPL3",
	.priority = RZ_BIN_PLUGIN_PRIORITY_LOW,
	.load_buffer = stub_load_buffer,
	.check_buffer = match_magic_check_buffer,
	.check_filename = match_ext_check_filename,
};

static RzBinPlugin plugin_mid_b = {
	.name = "b_mid",
	.desc = "default priority b",
	.license = "LGPL3",
	.priority = RZ_BIN_PLUGIN_PRIORITY_DEFAULT,
	.load_buffer = stub_load_buffer,
	.check_buffer = match_magic_check_buffer,
	.check_filename = match_ext_check_filename,
};

static RzBinPlugin plugin_mid_a = {
	.name = "a_mid",
	.desc = "default priority a",
	.license = "LGPL3",
	.priority = RZ_BIN_PLUGIN_PRIORITY_DEFAULT,
	.load_buffer = stub_load_buffer,
	.check_buffer = match_magic_check_buffer,
	.check_filename = match_ext_check_filename,
};

static RzBinPlugin plugin_high = {
	.name = "z_high",
	.desc = "high priority match",
	.license = "LGPL3",
	.priority = RZ_BIN_PLUGIN_PRIORITY_HIGH,
	.load_buffer = stub_load_buffer,
	.check_buffer = match_magic_check_buffer,
	.check_filename = match_ext_check_filename,
};

static RzBinPlugin plugin_nomatch = {
	.name = "0_nomatch",
	.desc = "never matches",
	.license = "LGPL3",
	.priority = RZ_BIN_PLUGIN_PRIORITY_HIGH + 1,
	.check_buffer = never_check_buffer,
};

static bool test_bin_plugins_priority_order(void) {
	static const ut8 data[] = { 'P', 'O', 'L', 'Y', 0, 0, 0, 0 };
	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	mu_assert_notnull(buf, "buffer");

	for (int order = 0; order < 2; order++) {
		RzBin *bin = rz_bin_new();
		mu_assert_notnull(bin, "rz_bin_new");
		if (order == 0) {
			rz_bin_plugin_add(bin, &plugin_low);
			rz_bin_plugin_add(bin, &plugin_mid_b);
			rz_bin_plugin_add(bin, &plugin_mid_a);
			rz_bin_plugin_add(bin, &plugin_high);
			rz_bin_plugin_add(bin, &plugin_nomatch);
		} else {
			rz_bin_plugin_add(bin, &plugin_nomatch);
			rz_bin_plugin_add(bin, &plugin_high);
			rz_bin_plugin_add(bin, &plugin_mid_a);
			rz_bin_plugin_add(bin, &plugin_mid_b);
			rz_bin_plugin_add(bin, &plugin_low);
		}

		RzPVector /*<RzBinPlugin *>*/ *matches = rz_bin_get_binplugins_by_buffer(bin, buf);
		mu_assert_notnull(matches, "compatible plugins vector");
		mu_assert_eq(rz_pvector_len(matches), 4, "4 matching plugins");
		mu_assert_streq(((RzBinPlugin *)rz_pvector_at(matches, 0))->name, "z_high", "high priority first");
		mu_assert_streq(((RzBinPlugin *)rz_pvector_at(matches, 1))->name, "a_mid", "tie-break alpha first");
		mu_assert_streq(((RzBinPlugin *)rz_pvector_at(matches, 2))->name, "b_mid", "tie-break beta second");
		mu_assert_streq(((RzBinPlugin *)rz_pvector_at(matches, 3))->name, "a_low", "low priority last");
		rz_pvector_free(matches);

		RzBinPlugin *selected = rz_bin_get_binplugin_by_buffer(bin, buf);
		mu_assert_notnull(selected, "selected plugin");
		mu_assert_streq(selected->name, "z_high", "highest priority selected");

		rz_bin_free(bin);
	}

	rz_buf_free(buf);
	mu_end;
}

static bool test_bin_plugins_no_match(void) {
	static const ut8 data[] = { 'N', 'O', 'P', 'E' };
	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	mu_assert_notnull(buf, "buffer");

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	rz_bin_plugin_add(bin, &plugin_high);
	rz_bin_plugin_add(bin, &plugin_nomatch);

	RzPVector /*<RzBinPlugin *>*/ *matches = rz_bin_get_binplugins_by_buffer(bin, buf);
	mu_assert_notnull(matches, "empty vector returned on no match");
	mu_assert_eq(rz_pvector_len(matches), 0, "0 matches");
	rz_pvector_free(matches);

	RzBinPlugin *selected = rz_bin_get_binplugin_by_buffer(bin, buf);
	mu_assert_null(selected, "NULL selected when no plugin matches");

	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static bool test_bin_plugins_tiebreak_only(void) {
	static const ut8 data[] = { 'P', 'O', 'L', 'Y' };
	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	mu_assert_notnull(buf, "buffer");

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	rz_bin_plugin_add(bin, &plugin_mid_b);
	rz_bin_plugin_add(bin, &plugin_mid_a);

	RzBinPlugin *selected = rz_bin_get_binplugin_by_buffer(bin, buf);
	mu_assert_notnull(selected, "selected plugin");
	mu_assert_streq(selected->name, "a_mid", "alphabetical tie-break deterministic");

	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static bool test_bin_plugins_filename_order(void) {
	static const ut8 data[] = { 'N', 'O', 'P', 'E', 0, 0, 0, 0 };
	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	mu_assert_notnull(buf, "buffer");

	for (int order = 0; order < 2; order++) {
		RzIO *io = rz_io_new();
		RzBin *bin = rz_bin_new();
		mu_assert_notnull(io, "rz_io_new");
		mu_assert_notnull(bin, "rz_bin_new");
		rz_io_bind(io, &bin->iob);
		if (order == 0) {
			rz_bin_plugin_add(bin, &plugin_low);
			rz_bin_plugin_add(bin, &plugin_mid_b);
			rz_bin_plugin_add(bin, &plugin_mid_a);
			rz_bin_plugin_add(bin, &plugin_high);
		} else {
			rz_bin_plugin_add(bin, &plugin_high);
			rz_bin_plugin_add(bin, &plugin_mid_a);
			rz_bin_plugin_add(bin, &plugin_mid_b);
			rz_bin_plugin_add(bin, &plugin_low);
		}

		RzBinOptions opt = { 0 };
		rz_bin_options_init(&opt, 0, 0, 0, false);
		opt.filename = "dir/sample.poly";
		RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
		mu_assert_notnull(bf, "open_buf via filename fallback");
		mu_assert_notnull(bf->o, "bin object");
		mu_assert_streq(bf->o->plugin->name, "z_high", "highest priority selected by filename");
		rz_bin_free(bin);
		rz_io_free(io);
	}

	// Equal-priority filename tie-break must pick alphabetical first regardless of registration order.
	RzIO *io = rz_io_new();
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(io, "rz_io_new tiebreak");
	mu_assert_notnull(bin, "rz_bin_new tiebreak");
	rz_io_bind(io, &bin->iob);
	rz_bin_plugin_add(bin, &plugin_mid_b);
	rz_bin_plugin_add(bin, &plugin_mid_a);
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "sample.poly";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open_buf tiebreak via filename");
	mu_assert_streq(bf->o->plugin->name, "a_mid", "alphabetical tie-break selected by filename");
	rz_bin_free(bin);
	rz_io_free(io);

	rz_buf_free(buf);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_bin_plugins_priority_order);
	mu_run_test(test_bin_plugins_no_match);
	mu_run_test(test_bin_plugins_tiebreak_only);
	mu_run_test(test_bin_plugins_filename_order);
	return tests_passed != tests_run;
}

mu_main(all_tests)
