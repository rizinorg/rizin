// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_io.h>
#include <rz_util.h>
#include "../unit/minunit.h"

static bool test_rust_auditable_bin_file(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/elf/rust_stripped", &opt);
	mu_assert_notnull(bf, "open rust_stripped");
	mu_assert_eq(RZ_BIN_LANGUAGE_MASK(bf->o->lang), RZ_BIN_LANGUAGE_RUST, "rust_stripped detected as rust");
	mu_assert_notnull(bf->o->info->compiler, "compiler detected");
	mu_assert_true(strstr(bf->o->info->compiler, "rustc version 1.91.0") != NULL, "rustc version extracted");
	RzPVector *deps = rz_bin_file_rust_auditable_deps(bf);
	mu_assert_null(deps, "rust_stripped has no .dep-v0 section");

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static bool test_rust_loadaddr_and_no_override(void) {
	size_t raw_sz = 0;
	ut8 *raw = (ut8 *)rz_file_slurp("bins/elf/rust_stripped", &raw_sz);
	mu_assert_notnull(raw, "slurp rust_stripped");

	// Open an already-sliced buffer with loadaddr == 0x1000 (matching rz_bin_open_io).
	const ut64 loadaddr = 0x1000;
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, raw_sz);
	free(raw);
	mu_assert_notnull(buf, "rust_stripped RzBuffer");

	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, loadaddr, false);
	opt.sz = raw_sz;
	opt.filename = "rust_stripped_loadaddr";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open rust_stripped with loadaddr");
	mu_assert_eq(RZ_BIN_LANGUAGE_MASK(bf->o->lang), RZ_BIN_LANGUAGE_RUST, "loadaddr rust_stripped detected as rust");
	mu_assert_notnull(bf->o->info->compiler, "loadaddr compiler detected");
	mu_assert_true(strstr(bf->o->info->compiler, "rustc version 1.91.0") != NULL, "loadaddr rustc version extracted");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// C++ binary must keep c++ language even if opened with rust compiler detection enabled.
	rz_bin_options_init(&opt, 0, 0, 0, false);
	bf = rz_bin_open(bin, "bins/elf/analysis/classes_Polygon", &opt);
	mu_assert_notnull(bf, "open cpp classes_Polygon");
	mu_assert_eq(RZ_BIN_LANGUAGE_MASK(bf->o->lang), RZ_BIN_LANGUAGE_CXX, "cpp binary remains c++");
	rz_bin_file_delete(bin, bf);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_rust_auditable_bin_file);
	mu_run_test(test_rust_loadaddr_and_no_override);
	return tests_passed != tests_run;
}

mu_main(all_tests)
