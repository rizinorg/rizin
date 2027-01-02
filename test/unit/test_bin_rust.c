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
		"{\"name\":\"aes\"},"
		"{\"name\":\"\",\"version\":\"0.0.1\"},"
		"{\"name\":123},"
		"{},"
		"42,"
		"{\"name\":\"my_app\",\"version\":\"\",\"source\":9,\"kind\":\"\"}"
		"]}";

	RzPVector *crates = rz_bin_rust_parse_auditable_json(sample);
	mu_assert_notnull(crates, "valid auditable JSON should parse");
	mu_assert_eq(rz_pvector_len(crates), 5, "5 valid crates expected");

	const RzBinRustCrate *c0 = rz_pvector_at(crates, 0);
	mu_assert_streq(c0->name, "aes", "sorted crate 0 name");
	mu_assert_null(c0->version, "crate 0 version omitted");
	mu_assert_null(c0->source, "crate 0 source omitted");
	mu_assert_null(c0->kind, "crate 0 kind omitted");

	const RzBinRustCrate *c1 = rz_pvector_at(crates, 1);
	mu_assert_streq(c1->name, "aes", "sorted crate 1 name");
	mu_assert_streq(c1->version, "0.7.5", "sorted crate 1 version");
	mu_assert_streq(c1->source, "crates.io", "sorted crate 1 source");
	mu_assert_null(c1->kind, "crate 1 kind omitted");

	const RzBinRustCrate *c2 = rz_pvector_at(crates, 2);
	mu_assert_streq(c2->name, "aes", "sorted crate 2 name");
	mu_assert_streq(c2->version, "0.8.4", "sorted crate 2 version");

	const RzBinRustCrate *c3 = rz_pvector_at(crates, 3);
	mu_assert_streq(c3->name, "my_app", "sorted crate 3 name");
	mu_assert_null(c3->version, "empty version ignored");
	mu_assert_null(c3->source, "non-string source ignored");
	mu_assert_null(c3->kind, "empty kind ignored");

	const RzBinRustCrate *c4 = rz_pvector_at(crates, 4);
	mu_assert_streq(c4->name, "tokio", "sorted crate 4 name");
	mu_assert_streq(c4->version, "1.43.0", "sorted crate 4 version");
	mu_assert_streq(c4->kind, "runtime", "sorted crate 4 kind");

	rz_pvector_free(crates);
	rz_bin_rust_crate_free(NULL);

	mu_assert_null(rz_bin_rust_parse_auditable_json("not json"), "malformed JSON returns NULL");
	mu_assert_null(rz_bin_rust_parse_auditable_json("[]"), "non-object root returns NULL");
	mu_assert_null(rz_bin_rust_parse_auditable_json("{}"), "missing packages returns NULL");
	mu_assert_null(rz_bin_rust_parse_auditable_json("{\"packages\":123}"), "non-array packages returns NULL");
	mu_end;
}

static bool test_rust_types_sdb_load(void) {
	const int widths[2] = { 32, 64 };
	const char *expected_structs[] = {
		"rust_str",
		"rust_slice",
		"rust_dyn_ptr",
		"rust_vtable_header",
		"rust_panic_location",
		"rust_vec",
		"rust_string",
	};
	for (size_t i = 0; i < 2; i++) {
		int bits = widths[i];
		RzTypeDB *typedb = rz_type_db_new();
		mu_assert_notnull(typedb, "typedb created");
		rz_type_db_set_bits(typedb, bits);
		rz_type_db_set_cpu(typedb, "x86");
		rz_type_db_set_os(typedb, "linux");
		rz_type_db_set_lang(typedb, "rust");
		// Self-aliasing must be safe.
		rz_type_db_set_lang(typedb, typedb->target->lang);
		rz_type_db_init(typedb, TEST_BUILD_TYPES_DIR, "x86", bits, "linux");
		mu_assert_notnull(typedb->pending_loads, "rust type SDB load stays deferred in pending_loads");

		RzBaseType *t_str = rz_type_db_get_struct(typedb, "rust_str");
		mu_assert_null(typedb->pending_loads, "accessing a type drains pending_loads");
		mu_assert_notnull(t_str, "rust_str struct exists");
		mu_assert_eq(rz_vector_len(&t_str->struct_data.members), 2, "rust_str has 2 members");

		RzBaseType *t_loc = rz_type_db_get_struct(typedb, "rust_panic_location");
		mu_assert_notnull(t_loc, "rust_panic_location struct exists");
		mu_assert_eq(rz_vector_len(&t_loc->struct_data.members), 4, "rust_panic_location has 4 members");

		for (size_t j = 0; j < RZ_ARRAY_SIZE(expected_structs); j++) {
			mu_assert_notnull(rz_type_db_get_struct(typedb, expected_structs[j]), "rust core struct loaded");
		}

		// Simulate DWARF purge + reload: rust types must stay deferred and survive reload.
		rz_type_db_purge(typedb);
		rz_type_db_reload(typedb, TEST_BUILD_TYPES_DIR);
		mu_assert_notnull(typedb->pending_loads, "reload stays deferred in pending_loads");
		for (size_t j = 0; j < RZ_ARRAY_SIZE(expected_structs); j++) {
			mu_assert_notnull(rz_type_db_get_struct(typedb, expected_structs[j]), "rust core struct survives purge+reload");
		}

		// Empty or unknown lang skips missing language SDB cleanly.
		rz_type_db_set_lang(typedb, "");
		rz_type_db_purge(typedb);
		rz_type_db_reload(typedb, TEST_BUILD_TYPES_DIR);
		mu_assert_null(rz_type_db_get_struct(typedb, "rust_str"), "rust_str not loaded for empty lang");

		rz_type_db_set_lang(typedb, "nonexistent_lang");
		rz_type_db_purge(typedb);
		rz_type_db_reload(typedb, TEST_BUILD_TYPES_DIR);
		mu_assert_null(rz_type_db_get_struct(typedb, "rust_str"), "rust_str not loaded for unknown lang");

		// Clearing lang stops loading rust SDBs on subsequent purge+reload.
		rz_type_db_set_lang(typedb, NULL);
		rz_type_db_purge(typedb);
		rz_type_db_reload(typedb, TEST_BUILD_TYPES_DIR);
		mu_assert_null(rz_type_db_get_struct(typedb, "rust_str"), "rust_str not loaded when lang is cleared");

		rz_type_db_free(typedb);
	}
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_rust_auditable_json_parse);
	mu_run_test(test_rust_types_sdb_load);
	return tests_passed != tests_run;
}

mu_main(all_tests)
