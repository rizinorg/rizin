// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "minunit.h"

static bool g_xtr_a_called = false;
static bool g_xtr_b_called = false;
static bool g_seen_foreign_obj = false;
static int g_fail_called = 0;
static int g_freed_count = 0;

static void dummy_free_xtr(void *xtr_obj) {
	if (xtr_obj) {
		g_freed_count++;
		free(xtr_obj);
	}
}

static void dummy_destroy(RzBin *bin) {
	if (bin && bin->cur && bin->cur->xtr_obj) {
		dummy_free_xtr(bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
}

static bool buf_starts_with(RzBuffer *b, const char *magic, size_t len) {
	ut8 tmp[8];
	if (!b || len > sizeof(tmp) || rz_buf_size(b) < len) {
		return false;
	}
	return rz_buf_read_at(b, 0, tmp, len) == (st64)len && !memcmp(tmp, magic, len);
}

static RzList /*<RzBinXtrData *>*/ *make_single_entry(RzBuffer *b) {
	RzList *list = rz_list_newf(rz_bin_xtrdata_free);
	if (!list) {
		return NULL;
	}
	RzBuffer *slice = rz_buf_new_slice(b, 0, rz_buf_size(b));
	if (!slice) {
		rz_list_free(list);
		return NULL;
	}
	RzBinXtrMetadata *meta = RZ_NEW0(RzBinXtrMetadata);
	if (!meta) {
		rz_buf_free(slice);
		rz_list_free(list);
		return NULL;
	}
	RzBinXtrData *data = rz_bin_xtrdata_new(slice, 0, rz_buf_size(b), 1, meta);
	rz_buf_free(slice);
	if (!data) {
		free(meta);
		rz_list_free(list);
		return NULL;
	}
	rz_list_append(list, data);
	return list;
}

static bool check_dual(RzBuffer *b) {
	return buf_starts_with(b, "DUAL", 4);
}

static RzList /*<RzBinXtrData *>*/ *extract_dual_a(RzBin *bin, RzBuffer *b) {
	g_xtr_a_called = true;
	if (!bin->cur || bin->cur->xtr_obj != NULL) {
		g_seen_foreign_obj = true;
		return NULL;
	}
	ut32 *tag = RZ_NEW0(ut32);
	*tag = 0xaaaa1111;
	bin->cur->xtr_obj = tag;
	return make_single_entry(b);
}

static RzList /*<RzBinXtrData *>*/ *extract_dual_b(RzBin *bin, RzBuffer *b) {
	g_xtr_b_called = true;
	if (!bin->cur || bin->cur->xtr_obj != NULL) {
		g_seen_foreign_obj = true;
		return NULL;
	}
	ut32 *tag = RZ_NEW0(ut32);
	*tag = 0xbbbb2222;
	bin->cur->xtr_obj = tag;
	return make_single_entry(b);
}

static bool check_fail_null(RzBuffer *b) {
	return buf_starts_with(b, "FAIL", 4);
}

static RzList /*<RzBinXtrData *>*/ *extract_fail_null(RzBin *bin, RzBuffer *b) {
	(void)bin;
	(void)b;
	g_fail_called++;
	return NULL;
}

static bool check_fail_empty(RzBuffer *b) {
	return buf_starts_with(b, "EMPT", 4);
}

static RzList /*<RzBinXtrData *>*/ *extract_fail_empty(RzBin *bin, RzBuffer *b) {
	(void)bin;
	(void)b;
	g_fail_called++;
	return rz_list_newf(rz_bin_xtrdata_free);
}

static bool test_xtr_open_buf_stops_after_first_match(void) {
	g_xtr_a_called = false;
	g_xtr_b_called = false;
	g_seen_foreign_obj = false;
	g_freed_count = 0;

	RzBinXtrPlugin xtr_a = {
		.name = "xtr.test_dual_a",
		.desc = "test dual a",
		.license = "LGPL3",
		.check_buffer = check_dual,
		.extractall_from_buffer = extract_dual_a,
		.destroy = dummy_destroy,
		.free_xtr = dummy_free_xtr,
	};
	RzBinXtrPlugin xtr_b = {
		.name = "xtr.test_dual_b",
		.desc = "test dual b",
		.license = "LGPL3",
		.check_buffer = check_dual,
		.extractall_from_buffer = extract_dual_b,
		.destroy = dummy_destroy,
		.free_xtr = dummy_free_xtr,
	};

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	bin->use_xtr = true;
	mu_assert_true(rz_bin_xtr_plugin_add(bin, &xtr_a), "add xtr_a");
	mu_assert_true(rz_bin_xtr_plugin_add(bin, &xtr_b), "add xtr_b");

	RzBuffer *buf = rz_buf_new_with_bytes((const ut8 *)"DUAL_PAYLOAD", 12);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "dual.bin";

	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open dual.bin");
	mu_assert_eq((int)g_xtr_a_called + (int)g_xtr_b_called, 1, "only one xtr plugin runs");
	mu_assert_false(g_seen_foreign_obj, "no foreign xtr_obj observed");
	mu_assert_notnull(bf->xtr_data, "xtr_data populated");
	mu_assert_eq(rz_list_length(bf->xtr_data), 1, "one extracted entry");
	mu_assert_eq(rz_list_length(bin->binfiles), 1, "single binfile created");

	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_assert_eq(g_freed_count, 1, "xtr_obj freed on rz_bin_free");
	mu_end;
}

static bool test_xtr_open_buf_preserves_prev_cur_and_falls_back(void) {
	g_xtr_a_called = false;
	g_seen_foreign_obj = false;
	g_fail_called = 0;
	g_freed_count = 0;

	RzBinXtrPlugin xtr_dual = {
		.name = "xtr.test_dual_single",
		.desc = "test dual",
		.license = "LGPL3",
		.check_buffer = check_dual,
		.extractall_from_buffer = extract_dual_a,
		.destroy = dummy_destroy,
		.free_xtr = dummy_free_xtr,
	};
	RzBinXtrPlugin xtr_null = {
		.name = "xtr.test_fail_null",
		.desc = "test fail null",
		.license = "LGPL3",
		.check_buffer = check_fail_null,
		.extractall_from_buffer = extract_fail_null,
	};
	RzBinXtrPlugin xtr_empty = {
		.name = "xtr.test_fail_empty",
		.desc = "test fail empty",
		.license = "LGPL3",
		.check_buffer = check_fail_empty,
		.extractall_from_buffer = extract_fail_empty,
	};

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	bin->use_xtr = true;
	mu_assert_true(rz_bin_xtr_plugin_add(bin, &xtr_dual), "add xtr_dual");
	mu_assert_true(rz_bin_xtr_plugin_add(bin, &xtr_null), "add xtr_null");
	mu_assert_true(rz_bin_xtr_plugin_add(bin, &xtr_empty), "add xtr_empty");

	// Open an initial plain file so bin->cur is already non-NULL
	RzBuffer *plain = rz_buf_new_with_bytes((const ut8 *)"PLAIN", 5);
	RzBinOptions opt_plain;
	rz_bin_options_init(&opt_plain, -1, 0, 0, false);
	opt_plain.filename = "plain.bin";
	opt_plain.pluginname = "any";
	RzBinFile *prev_bf = rz_bin_open_buf(bin, plain, &opt_plain);
	mu_assert_notnull(prev_bf, "open plain.bin");
	mu_assert_null(prev_bf->xtr_obj, "plain.bin xtr_obj starts NULL");
	mu_assert_ptreq(bin->cur, prev_bf, "bin->cur is plain.bin");

	// Failed xtr (NULL) must fall back to regular loader without leaving an empty binfile
	RzBuffer *fail_buf = rz_buf_new_with_bytes((const ut8 *)"FAIL_DATA", 9);
	RzBinOptions opt_fail;
	rz_bin_options_init(&opt_fail, -1, 0, 0, false);
	opt_fail.filename = "fail.bin";
	RzBinFile *fail_bf = rz_bin_open_buf(bin, fail_buf, &opt_fail);
	mu_assert_notnull(fail_bf, "fail.bin falls back to regular loader");
	mu_assert_notnull(fail_bf->o, "fail.bin has loaded object");
	mu_assert_eq(rz_list_length(bin->binfiles), 2, "no orphan empty binfile on NULL xtr");

	// Failed xtr (empty list) must also fall back cleanly
	RzBuffer *empty_buf = rz_buf_new_with_bytes((const ut8 *)"EMPT_DATA", 9);
	RzBinOptions opt_empty;
	rz_bin_options_init(&opt_empty, -1, 0, 0, false);
	opt_empty.filename = "empty.bin";
	RzBinFile *empty_bf = rz_bin_open_buf(bin, empty_buf, &opt_empty);
	mu_assert_notnull(empty_bf, "empty.bin falls back to regular loader");
	mu_assert_notnull(empty_bf->o, "empty.bin has loaded object");
	mu_assert_eq(g_fail_called, 2, "both failing xtr plugins were invoked");
	mu_assert_eq(rz_list_length(bin->binfiles), 3, "no orphan empty binfile on empty xtr");

	// Successful xtr while another bin->cur is active must not write into prev_bf->xtr_obj
	rz_bin_set_cur_binfile(bin, prev_bf);
	RzBuffer *dual_buf = rz_buf_new_with_bytes((const ut8 *)"DUAL_SECOND", 11);
	RzBinOptions opt_dual;
	rz_bin_options_init(&opt_dual, -1, 0, 0, false);
	opt_dual.filename = "dual2.bin";
	RzBinFile *dual_bf = rz_bin_open_buf(bin, dual_buf, &opt_dual);
	mu_assert_notnull(dual_bf, "open dual2.bin");
	mu_assert_null(prev_bf->xtr_obj, "previous non-xtr binfile xtr_obj untouched");
	mu_assert_notnull(dual_bf->xtr_obj, "new xtr binfile received xtr_obj");
	mu_assert_ptreq(bin->cur, dual_bf, "bin->cur updated to dual2.bin");
	mu_assert_eq(rz_list_length(bin->binfiles), 4, "four binfiles total");

	rz_buf_free(plain);
	rz_buf_free(fail_buf);
	rz_buf_free(empty_buf);
	rz_buf_free(dual_buf);
	rz_bin_free(bin);
	mu_assert_eq(g_freed_count, 1, "dual2 xtr_obj freed on rz_bin_free");
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_xtr_open_buf_stops_after_first_match);
	mu_run_test(test_xtr_open_buf_preserves_prev_cur_and_falls_back);
	return tests_passed != tests_run;
}

mu_main(all_tests)
