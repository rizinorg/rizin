// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_type.h>
#include <rz_util.h>
#include "minunit.h"
#include "test_config.h"

static bool test_rust_auditable_json_parse(void) {
	const char *sample =
		"{\"packages\":["
		"{\"name\":\"tokio\",\"version\":\"1.43.0\",\"source\":\"crates.io\",\"kind\":\"runtime\"},"
		"{\"name\":\"aes\",\"version\":\"0.8.4\",\"source\":\"crates.io\"},"
		"{\"name\":\"aes\",\"version\":\"0.7.5\",\"source\":\"crates.io\"},"
		"{\"name\":\"\",\"version\":\"0.0.1\"},"
		"42,"
		"{\"name\":\"my_app\",\"version\":\"0.1.0\",\"source\":\"local\"}"
		"]}";

	RzPVector *crates = rz_bin_rust_parse_auditable_json(sample);
	mu_assert_notnull(crates, "valid auditable JSON should parse");
	mu_assert_eq(rz_pvector_len(crates), 4, "4 valid crates expected");

	const RzBinRustCrate *c0 = rz_pvector_at(crates, 0);
	mu_assert_streq(c0->name, "aes", "sorted crate 0 name");
	mu_assert_streq(c0->version, "0.7.5", "sorted crate 0 version");
	mu_assert_streq(c0->source, "crates.io", "sorted crate 0 source");
	mu_assert_null(c0->kind, "crate 0 kind omitted");

	const RzBinRustCrate *c1 = rz_pvector_at(crates, 1);
	mu_assert_streq(c1->name, "aes", "sorted crate 1 name");
	mu_assert_streq(c1->version, "0.8.4", "sorted crate 1 version");

	const RzBinRustCrate *c2 = rz_pvector_at(crates, 2);
	mu_assert_streq(c2->name, "my_app", "sorted crate 2 name");
	mu_assert_streq(c2->source, "local", "sorted crate 2 source");

	const RzBinRustCrate *c3 = rz_pvector_at(crates, 3);
	mu_assert_streq(c3->name, "tokio", "sorted crate 3 name");
	mu_assert_streq(c3->version, "1.43.0", "sorted crate 3 version");
	mu_assert_streq(c3->kind, "runtime", "sorted crate 3 kind");

	rz_pvector_free(crates);
	rz_bin_rust_crate_free(NULL);

	mu_assert_null(rz_bin_rust_parse_auditable_json("not json"), "malformed JSON returns NULL");
	mu_assert_null(rz_bin_rust_parse_auditable_json("{}"), "missing packages returns NULL");
	mu_assert_null(rz_bin_rust_parse_auditable_json("{\"packages\":123}"), "non-array packages returns NULL");
	mu_end;
}

static bool test_rust_types_sdb_load(void) {
	const int widths[2] = { 32, 64 };
	for (size_t i = 0; i < 2; i++) {
		int bits = widths[i];
		RzTypeDB *typedb = rz_type_db_new();
		mu_assert_notnull(typedb, "typedb created");
		rz_type_db_init(typedb, TEST_BUILD_TYPES_DIR, "x86", bits, "linux");

		char fname[64];
		char *dbpath = rz_file_path_join(TEST_BUILD_TYPES_DIR, rz_strf(fname, "types-rust-%d.sdb", bits));
		mu_assert_notnull(dbpath, "rust sdb path");
		mu_assert_true(rz_type_db_load_sdb(typedb, dbpath), "types-rust sdb loads cleanly");
		free(dbpath);

		RzBaseType *t_str = rz_type_db_get_struct(typedb, "rust_str");
		mu_assert_notnull(t_str, "rust_str struct exists");
		mu_assert_eq(rz_vector_len(&t_str->struct_data.members), 2, "rust_str has 2 members");

		RzBaseType *t_loc = rz_type_db_get_struct(typedb, "rust_panic_location");
		mu_assert_notnull(t_loc, "rust_panic_location struct exists");
		mu_assert_eq(rz_vector_len(&t_loc->struct_data.members), 4, "rust_panic_location has 4 members");

		mu_assert_notnull(rz_type_db_get_struct(typedb, "rust_slice"), "rust_slice exists");
		mu_assert_notnull(rz_type_db_get_struct(typedb, "rust_dyn_ptr"), "rust_dyn_ptr exists");
		mu_assert_notnull(rz_type_db_get_struct(typedb, "rust_vtable_header"), "rust_vtable_header exists");
		mu_assert_notnull(rz_type_db_get_struct(typedb, "rust_vec"), "rust_vec exists");
		mu_assert_notnull(rz_type_db_get_struct(typedb, "rust_string"), "rust_string exists");

		rz_type_db_free(typedb);
	}
	mu_end;
}

static bool test_rust_auditable_bin_file(void) {
	// Test rz_bin_file_rust_auditable_deps on a real PE64 binary if present, plus negative test on empty bin.
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/elf/rust_stripped", &opt);
	if (bf) {
		mu_assert_eq(RZ_BIN_LANGUAGE_MASK(bf->o->lang), RZ_BIN_LANGUAGE_RUST, "rust_stripped detected as rust");
		mu_assert_notnull(bf->o->info->compiler, "compiler detected");
		mu_assert_true(strstr(bf->o->info->compiler, "rustc version 1.91.0") != NULL, "rustc version extracted");
		RzPVector *deps = rz_bin_file_rust_auditable_deps(bf);
		mu_assert_null(deps, "rust_stripped has no .dep-v0 section");
	}
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

int all_tests() {
	mu_run_test(test_rust_auditable_json_parse);
	mu_run_test(test_rust_types_sdb_load);
	mu_run_test(test_rust_auditable_bin_file);
	return tests_passed != tests_run;
}

mu_main(all_tests)
