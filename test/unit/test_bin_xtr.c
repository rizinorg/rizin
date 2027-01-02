// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "../../librz/bin/format/pe/pemixed.h"
#include "minunit.h"

static const ut8 mock_xtr_magic[8] = { 'M', 'X', 'T', 'R', 0x01, 0x02, 0x03, 0x04 };

static bool mock_check_buffer(RzBuffer *b) {
	ut8 hdr[sizeof(mock_xtr_magic)] = { 0 };
	return rz_buf_read_at(b, 0, hdr, sizeof(hdr)) == (st64)sizeof(hdr) &&
		!memcmp(hdr, mock_xtr_magic, sizeof(hdr));
}

static bool mock_load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	(void)bf;
	(void)obj;
	(void)buf;
	(void)sdb;
	return true;
}

static RzBinInfo *mock_info(RzBinFile *bf) {
	(void)bf;
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}
	ret->arch = rz_str_dup("arm");
	ret->machine = rz_str_dup("armv7");
	ret->type = rz_str_dup("EXEC");
	ret->bits = 32;
	ret->big_endian = true;
	return ret;
}

static RzBinPlugin mock_bin_plugin = {
	.name = "mock_xtr_inner",
	.desc = "Mock inner bin plugin for xtr metadata preservation tests",
	.license = "LGPL-3.0-only",
	.check_buffer = &mock_check_buffer,
	.load_buffer = &mock_load_buffer,
	.info = &mock_info,
};

static bool test_xtr_set_obj_null_and_empty_metadata(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	mu_assert_true(rz_bin_plugin_add(bin, &mock_bin_plugin), "add mock plugin");

	RzBuffer *buf = rz_buf_new_with_bytes(mock_xtr_magic, sizeof(mock_xtr_magic));
	mu_assert_notnull(buf, "mock buffer");

	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "mock_xtr.bin";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open mock buffer");

	RzBinObjectLoadOptions obj_opts = { 0 };

	// 1. NULL data->metadata must not crash and must preserve inner plugin info.
	RzBinXtrData *xtr_null = rz_bin_xtrdata_new(buf, 0, sizeof(mock_xtr_magic), 1, NULL);
	mu_assert_notnull(xtr_null, "xtrdata with NULL metadata");
	mu_assert_true(rz_bin_file_set_xtr_data_as_current_obj(bin, bf, &obj_opts, xtr_null), "set xtr NULL metadata");
	mu_assert_notnull(bf->o->info, "o->info present");
	mu_assert_streq(bf->o->info->arch, "arm", "NULL metadata preserves arch");
	mu_assert_streq(bf->o->info->machine, "armv7", "NULL metadata preserves machine");
	mu_assert_streq(bf->o->info->type, "EXEC", "NULL metadata preserves type");
	mu_assert_eq(bf->o->info->bits, 32, "NULL metadata preserves bits");
	mu_assert_true(bf->o->info->big_endian, "NULL metadata preserves big_endian");
	rz_bin_xtrdata_free(xtr_null);

	// 2. Empty strings and bits == 0 must not wipe inner plugin info.
	RzBinXtrMetadata *meta_empty = RZ_NEW0(RzBinXtrMetadata);
	mu_assert_notnull(meta_empty, "empty metadata");
	meta_empty->arch = rz_str_dup("");
	meta_empty->machine = rz_str_dup("");
	meta_empty->type = rz_str_dup("");
	meta_empty->bits = 0;
	meta_empty->big_endian = false;
	RzBinXtrData *xtr_empty = rz_bin_xtrdata_new(buf, 0, sizeof(mock_xtr_magic), 1, meta_empty);
	mu_assert_notnull(xtr_empty, "xtrdata with empty metadata");
	mu_assert_true(rz_bin_file_set_xtr_data_as_current_obj(bin, bf, &obj_opts, xtr_empty), "set xtr empty metadata");
	mu_assert_streq(bf->o->info->arch, "arm", "empty metadata preserves arch");
	mu_assert_streq(bf->o->info->machine, "armv7", "empty metadata preserves machine");
	mu_assert_streq(bf->o->info->type, "EXEC", "empty metadata preserves type");
	mu_assert_eq(bf->o->info->bits, 32, "empty metadata preserves bits");
	mu_assert_true(bf->o->info->big_endian, "empty metadata preserves big_endian");
	rz_bin_xtrdata_free(xtr_empty);

	// 3. Partial metadata overwrites only non-empty fields and preserves the rest.
	RzBinXtrMetadata *meta_partial = RZ_NEW0(RzBinXtrMetadata);
	mu_assert_notnull(meta_partial, "partial metadata");
	meta_partial->arch = rz_str_dup("x86");
	meta_partial->bits = 0;
	meta_partial->big_endian = false;
	RzBinXtrData *xtr_partial = rz_bin_xtrdata_new(buf, 0, sizeof(mock_xtr_magic), 1, meta_partial);
	mu_assert_notnull(xtr_partial, "xtrdata with partial metadata");
	mu_assert_true(rz_bin_file_set_xtr_data_as_current_obj(bin, bf, &obj_opts, xtr_partial), "set xtr partial metadata");
	mu_assert_streq(bf->o->info->arch, "x86", "partial metadata updates arch");
	mu_assert_streq(bf->o->info->machine, "armv7", "partial metadata preserves machine");
	mu_assert_streq(bf->o->info->type, "EXEC", "partial metadata preserves type");
	mu_assert_eq(bf->o->info->bits, 32, "partial metadata preserves bits");
	mu_assert_true(bf->o->info->big_endian, "partial metadata preserves big_endian");
	rz_bin_xtrdata_free(xtr_partial);

	// 4. Full metadata overwrites all fields including bits and big_endian.
	RzBinXtrMetadata *meta_full = RZ_NEW0(RzBinXtrMetadata);
	mu_assert_notnull(meta_full, "full metadata");
	meta_full->arch = rz_str_dup("x86");
	meta_full->machine = rz_str_dup("amd64");
	meta_full->type = rz_str_dup("DYLIB");
	meta_full->bits = 64;
	meta_full->big_endian = false;
	RzBinXtrData *xtr_full = rz_bin_xtrdata_new(buf, 0, sizeof(mock_xtr_magic), 2, meta_full);
	mu_assert_notnull(xtr_full, "xtrdata with full metadata");
	mu_assert_true(rz_bin_file_set_xtr_data_as_current_obj(bin, bf, &obj_opts, xtr_full), "set xtr full metadata");
	mu_assert_streq(bf->o->info->arch, "x86", "full metadata updates arch");
	mu_assert_streq(bf->o->info->machine, "amd64", "full metadata updates machine");
	mu_assert_streq(bf->o->info->type, "DYLIB", "full metadata updates type");
	mu_assert_eq(bf->o->info->bits, 64, "full metadata updates bits");
	mu_assert_false(bf->o->info->big_endian, "full metadata updates big_endian");
	mu_assert_eq(bf->narch, 2, "narch updated from file_count");
	rz_bin_xtrdata_free(xtr_full);

	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);
	rz_bin_plugin_del(bin, &mock_bin_plugin);
	rz_bin_free(bin);
	mu_end;
}

static bool test_pemixed_invalid_inputs(void) {
	const ut8 invalid[16] = { 'N', 'O', 'T', 'P', 'E', 0 };
	mu_assert_null(rz_bin_pemixed_from_bytes_new(invalid, sizeof(invalid)), "invalid PE returns NULL");
	rz_bin_pemixed_free(NULL);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_xtr_set_obj_null_and_empty_metadata);
	mu_run_test(test_pemixed_invalid_inputs);
	return tests_passed != tests_run;
}

mu_main(all_tests)
