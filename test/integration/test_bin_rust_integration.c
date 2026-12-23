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

int all_tests(void) {
	mu_run_test(test_rust_auditable_bin_file);
	return tests_passed != tests_run;
}

mu_main(all_tests)
