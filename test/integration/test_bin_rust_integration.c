// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_core.h>
#include <rz_io.h>
#include <rz_type.h>
#include <rz_util.h>
#include <rz_util/rz_json.h>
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

static bool test_rust_dwarf_preserves_core_types(void) {
	const char *bins[] = {
		"bins/elf/analysis/rust_full",
		"bins/pe/rust_any.exe",
		"bins/elf/rust_any_arm",
	};
	const char *expected_structs[] = {
		"rust_str",
		"rust_vec",
		"rust_slice",
		"rust_string",
		"rust_vtable_header",
		"rust_dyn_ptr",
		"rust_panic_location",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bins); i++) {
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "rz_core_new");
		mu_assert_true(rz_core_file_open_load(core, bins[i], 0, RZ_PERM_R, false), "open rust DWARF binary");

		RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
		mu_assert_notnull(typedb, "typedb present");
		for (size_t j = 0; j < RZ_ARRAY_SIZE(expected_structs); j++) {
			mu_assert_notnull(rz_type_db_get_struct(typedb, expected_structs[j]), "rust core struct survives DWARF load");
		}

		// Non-auditable DWARF binary must not expose cargo_auditable in iHj.
		char *ihj = rz_core_cmd_str(core, "iHj");
		mu_assert_notnull(ihj, "iHj output");
		mu_assert_null(strstr(ihj, "cargo_auditable"), "non-auditable binary omits cargo_auditable in iHj");
		free(ihj);

		rz_core_free(core);
	}
	mu_end;
}

static bool test_rust_stripped_lazy_types_and_ihj(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	mu_assert_true(rz_core_file_open_load(core, "bins/elf/rust_stripped", 0, RZ_PERM_R, false), "open rust_stripped");

	// Opening a stripped Rust binary without querying types must keep pending_loads deferred.
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	mu_assert_notnull(typedb, "typedb present");
	mu_assert_notnull(typedb->pending_loads, "stripped Rust binary keeps pending_loads deferred");

	// Querying a type materializes types-rust-64.sdb lazily.
	mu_assert_notnull(rz_type_db_get_struct(typedb, "rust_str"), "rust_str loaded lazily");
	mu_assert_null(typedb->pending_loads, "pending_loads drained after type query");

	rz_core_free(core);
	mu_end;
}

static bool test_rust_auditable_core_ihj(void) {
	const char *manifest =
		"{\"packages\":["
		"{\"name\":\"tokio\",\"version\":\"1.43.0\",\"source\":\"crates.io\",\"kind\":\"runtime\"},"
		"{\"name\":\"aes\",\"version\":\"0.8.4\",\"source\":\"crates.io\"}"
		"]}";
	int zlen = 0;
	ut8 *zdata = rz_deflatew((const ut8 *)manifest, (int)strlen(manifest), NULL, &zlen, 15);
	mu_assert_notnull(zdata, "deflate auditable manifest");

	const char shstr[] = "\0.shstrtab\0.dep-v0\0";
	const size_t shstr_sz = sizeof(shstr) - 1;
	const size_t shstr_off = 64;
	const size_t sec_off = (shstr_off + shstr_sz + 7) & ~(size_t)7;
	const size_t shoff = (sec_off + (size_t)zlen + 7) & ~(size_t)7;
	const size_t total = shoff + 3 * 64;

	ut8 *elf = RZ_NEWS0(ut8, total);
	if (!elf) {
		free(zdata);
		mu_fail("alloc synthetic ELF64");
		return false;
	}
	elf[0] = 0x7f;
	elf[1] = 'E';
	elf[2] = 'L';
	elf[3] = 'F';
	elf[4] = 2;
	elf[5] = 1;
	elf[6] = 1;
	rz_write_le16(elf + 16, 2);
	rz_write_le16(elf + 18, 62);
	rz_write_le32(elf + 20, 1);
	rz_write_le64(elf + 40, shoff);
	rz_write_le16(elf + 52, 64);
	rz_write_le16(elf + 54, 56);
	rz_write_le16(elf + 58, 64);
	rz_write_le16(elf + 60, 3);
	rz_write_le16(elf + 62, 1);
	memcpy(elf + shstr_off, shstr, shstr_sz);
	memcpy(elf + sec_off, zdata, (size_t)zlen);
	free(zdata);

	ut8 *sh1 = elf + shoff + 64;
	rz_write_le32(sh1 + 0, 1);
	rz_write_le32(sh1 + 4, 3);
	rz_write_le64(sh1 + 24, shstr_off);
	rz_write_le64(sh1 + 32, shstr_sz);
	rz_write_le64(sh1 + 48, 1);

	ut8 *sh2 = elf + shoff + 128;
	rz_write_le32(sh2 + 0, 11);
	rz_write_le32(sh2 + 4, 1);
	rz_write_le64(sh2 + 24, sec_off);
	rz_write_le64(sh2 + 32, (ut64)zlen);
	rz_write_le64(sh2 + 48, 1);

	char *tmp_path = rz_file_temp("rz_rust_auditable_ihj");
	mu_assert_notnull(tmp_path, "create temp path");
	bool dumped = rz_file_dump(tmp_path, elf, (int)total, false);
	free(elf);
	mu_assert_true(dumped, "dump synthetic auditable ELF64");

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	mu_assert_true(rz_core_file_open_load(core, tmp_path, 0, RZ_PERM_R, false), "open synthetic auditable ELF64 in core");
	char *ihj = rz_core_cmd_str(core, "iHj");
	mu_assert_notnull(ihj, "iHj output");
	RzJson *root = rz_json_parse(ihj);
	mu_assert_notnull(root, "parse iHj JSON");
	const RzJson *crates = rz_json_get(root, "cargo_auditable");
	mu_assert_notnull(crates, "iHj contains cargo_auditable");
	mu_assert_eq(crates->type, RZ_JSON_ARRAY, "iHj cargo_auditable is JSON array");
	mu_assert_eq(crates->children.count, 2, "iHj exposes both crates");
	rz_json_free(root);
	free(ihj);

	rz_core_free(core);
	rz_file_rm(tmp_path);
	free(tmp_path);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_rust_auditable_bin_file);
	mu_run_test(test_rust_loadaddr_and_no_override);
	mu_run_test(test_rust_dwarf_preserves_core_types);
	mu_run_test(test_rust_stripped_lazy_types_and_ihj);
	mu_run_test(test_rust_auditable_core_ihj);
	return tests_passed != tests_run;
}

mu_main(all_tests)
