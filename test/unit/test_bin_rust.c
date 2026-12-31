// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_io.h>
#include <rz_type.h>
#include <rz_util.h>
#include <rz_util/rz_json.h>
#include <rz_util/rz_structured_data.h>
#include "minunit.h"
#include "test_config.h"

static const char *json_str_field(const RzJson *obj, const char *key) {
	const RzJson *node = rz_json_get(obj, key);
	return (node && node->type == RZ_JSON_STRING) ? node->str_value : NULL;
}

static ut8 *build_synthetic_elf64_with_section(const char *sec_name, const ut8 *payload, size_t payload_sz, size_t *out_sz) {
	const char shstr_hdr[] = "\0.shstrtab\0";
	const size_t shstr_hdr_len = sizeof(shstr_hdr) - 1;
	const size_t sec_name_len = strlen(sec_name) + 1;
	const size_t shstr_sz = shstr_hdr_len + sec_name_len;

	const size_t shstr_off = 64;
	const size_t sec_off = (shstr_off + shstr_sz + 7) & ~(size_t)7;
	const size_t shoff = (sec_off + payload_sz + 7) & ~(size_t)7;
	const size_t total = shoff + 3 * 64;

	ut8 *buf = RZ_NEWS0(ut8, total);
	if (!buf) {
		return NULL;
	}

	// Elf64_Ehdr
	buf[0] = 0x7f;
	buf[1] = 'E';
	buf[2] = 'L';
	buf[3] = 'F';
	buf[4] = 2; // ELFCLASS64
	buf[5] = 1; // ELFDATA2LSB
	buf[6] = 1; // EV_CURRENT
	rz_write_le16(buf + 16, 2); // ET_EXEC
	rz_write_le16(buf + 18, 62); // EM_X86_64
	rz_write_le32(buf + 20, 1); // EV_CURRENT
	rz_write_le64(buf + 40, shoff); // e_shoff
	rz_write_le16(buf + 52, 64); // e_ehsize
	rz_write_le16(buf + 54, 56); // e_phentsize
	rz_write_le16(buf + 58, 64); // e_shentsize
	rz_write_le16(buf + 60, 3); // e_shnum
	rz_write_le16(buf + 62, 1); // e_shstrndx

	// .shstrtab
	memcpy(buf + shstr_off, shstr_hdr, shstr_hdr_len);
	memcpy(buf + shstr_off + shstr_hdr_len, sec_name, sec_name_len);

	// Section payload
	if (payload && payload_sz > 0) {
		memcpy(buf + sec_off, payload, payload_sz);
	}

	// Shdr[1]: .shstrtab
	ut8 *sh1 = buf + shoff + 64;
	rz_write_le32(sh1 + 0, 1); // sh_name -> ".shstrtab"
	rz_write_le32(sh1 + 4, 3); // SHT_STRTAB
	rz_write_le64(sh1 + 24, shstr_off);
	rz_write_le64(sh1 + 32, shstr_sz);
	rz_write_le64(sh1 + 48, 1);

	// Shdr[2]: sec_name
	ut8 *sh2 = buf + shoff + 128;
	rz_write_le32(sh2 + 0, (ut32)shstr_hdr_len);
	rz_write_le32(sh2 + 4, 1); // SHT_PROGBITS
	rz_write_le64(sh2 + 24, sec_off);
	rz_write_le64(sh2 + 32, payload_sz);
	rz_write_le64(sh2 + 48, 1);

	*out_sz = total;
	return buf;
}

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

static bool test_rust_auditable_structured_data(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	const char *manifest =
		"{\"packages\":["
		"{\"name\":\"tokio\",\"version\":\"1.43.0\",\"source\":\"crates.io\",\"kind\":\"runtime\"},"
		"{\"name\":\"minimal\"},"
		"{\"name\":\"aes\",\"version\":\"0.8.4\",\"source\":\"crates.io\"}"
		"]}";
	int zlen = 0;
	ut8 *zdata = rz_deflatew((const ut8 *)manifest, (int)strlen(manifest), NULL, &zlen, 15);
	mu_assert_notnull(zdata, "deflate auditable manifest");
	mu_assert_true(zlen > 2, "compressed payload non-empty");

	size_t elf_sz = 0;
	ut8 *elf_bytes = build_synthetic_elf64_with_section(".dep-v0", zdata, (size_t)zlen, &elf_sz);
	free(zdata);
	mu_assert_notnull(elf_bytes, "build synthetic auditable ELF64");

	RzBuffer *buf = rz_buf_new_with_bytes(elf_bytes, elf_sz);
	free(elf_bytes);
	mu_assert_notnull(buf, "RzBuffer for auditable ELF64");

	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.sz = elf_sz;
	opt.filename = "synthetic_auditable_elf";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open synthetic auditable ELF64");
	mu_assert_eq(RZ_BIN_LANGUAGE_MASK(bf->o->lang), RZ_BIN_LANGUAGE_RUST, "auditable ELF detected as rust");
	mu_assert_streq(bf->o->info->compiler, "rustc (cargo-auditable)", "cargo-auditable compiler fallback");

	const RzStructuredData *sd = rz_bin_object_get_structured_data(bf->o);
	mu_assert_notnull(sd, "structured_data present");
	char *sd_json = rz_structured_data_to_json(sd);
	mu_assert_notnull(sd_json, "structured_data JSON");

	RzJson *root = rz_json_parse(sd_json);
	mu_assert_notnull(root, "parse structured_data JSON");
	mu_assert_notnull(rz_json_get(root, "elf"), "elf header preserved in structured_data");
	const RzJson *crates = rz_json_get(root, "cargo_auditable");
	mu_assert_notnull(crates, "cargo_auditable array present in structured_data");
	mu_assert_eq(crates->type, RZ_JSON_ARRAY, "cargo_auditable is JSON array");
	mu_assert_eq(crates->children.count, 3, "3 crates in structured_data");

	const RzJson *c0 = crates->children.first;
	mu_assert_notnull(c0, "first crate");
	mu_assert_streq(json_str_field(c0, "name"), "aes", "crate 0 name");
	mu_assert_streq(json_str_field(c0, "version"), "0.8.4", "crate 0 version");
	mu_assert_streq(json_str_field(c0, "source"), "crates.io", "crate 0 source");
	mu_assert_null(rz_json_get(c0, "kind"), "crate 0 omits NULL kind");

	const RzJson *c1 = c0->next;
	mu_assert_notnull(c1, "second crate");
	mu_assert_streq(json_str_field(c1, "name"), "minimal", "crate 1 name");
	mu_assert_null(rz_json_get(c1, "version"), "crate 1 omits NULL version");
	mu_assert_null(rz_json_get(c1, "source"), "crate 1 omits NULL source");
	mu_assert_null(rz_json_get(c1, "kind"), "crate 1 omits NULL kind");

	const RzJson *c2 = c1->next;
	mu_assert_notnull(c2, "third crate");
	mu_assert_streq(json_str_field(c2, "name"), "tokio", "crate 2 name");
	mu_assert_streq(json_str_field(c2, "version"), "1.43.0", "crate 2 version");
	mu_assert_streq(json_str_field(c2, "source"), "crates.io", "crate 2 source");
	mu_assert_streq(json_str_field(c2, "kind"), "runtime", "crate 2 kind");

	rz_json_free(root);
	free(sd_json);
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// Negative case 1: empty packages array must not add cargo_auditable to structured_data.
	const char *empty_manifest = "{\"packages\":[]}";
	zlen = 0;
	zdata = rz_deflatew((const ut8 *)empty_manifest, (int)strlen(empty_manifest), NULL, &zlen, 15);
	mu_assert_notnull(zdata, "deflate empty manifest");
	elf_bytes = build_synthetic_elf64_with_section(".dep-v0", zdata, (size_t)zlen, &elf_sz);
	free(zdata);
	mu_assert_notnull(elf_bytes, "build empty-auditable ELF64");
	buf = rz_buf_new_with_bytes(elf_bytes, elf_sz);
	free(elf_bytes);
	mu_assert_notnull(buf, "RzBuffer for empty-auditable ELF64");

	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.sz = elf_sz;
	opt.filename = "synthetic_empty_auditable_elf";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open empty-auditable ELF64");
	sd = rz_bin_object_get_structured_data(bf->o);
	mu_assert_notnull(sd, "structured_data present for empty manifest");
	sd_json = rz_structured_data_to_json(sd);
	mu_assert_notnull(sd_json, "structured_data JSON for empty manifest");
	mu_assert_null(strstr(sd_json, "cargo_auditable"), "empty packages omits cargo_auditable key");
	free(sd_json);
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// Negative case 2: corrupt zlib payload in __dep_v0 returns NULL and omits cargo_auditable.
	const ut8 corrupt_zlib[] = { 0x78, 0x9c, 0xff, 0xff, 0x00, 0x00 };
	elf_bytes = build_synthetic_elf64_with_section("__dep_v0", corrupt_zlib, sizeof(corrupt_zlib), &elf_sz);
	mu_assert_notnull(elf_bytes, "build corrupt-auditable ELF64");
	buf = rz_buf_new_with_bytes(elf_bytes, elf_sz);
	free(elf_bytes);
	mu_assert_notnull(buf, "RzBuffer for corrupt-auditable ELF64");

	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.sz = elf_sz;
	opt.filename = "synthetic_corrupt_auditable_elf";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open corrupt-auditable ELF64");
	mu_assert_null(rz_bin_file_rust_auditable_deps(bf), "corrupt zlib returns NULL");
	sd = rz_bin_object_get_structured_data(bf->o);
	mu_assert_notnull(sd, "structured_data present for corrupt-auditable ELF64");
	sd_json = rz_structured_data_to_json(sd);
	mu_assert_notnull(sd_json, "structured_data JSON for corrupt-auditable ELF64");
	mu_assert_null(strstr(sd_json, "cargo_auditable"), "corrupt zlib omits cargo_auditable key");
	free(sd_json);
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// Negative case 3: non-auditable ELF with decoy + Windows backslash rustc commit in .rodata.
	const char rodata_payload[] =
		"/rustc/ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ/bad "
		"/rustc/0123456789abcdef0123456789abcdef01234567Xnoterm "
		"\\rustc\\0123456789abcdef0123456789abcdef01234567\\library";
	elf_bytes = build_synthetic_elf64_with_section(".rodata", (const ut8 *)rodata_payload, sizeof(rodata_payload), &elf_sz);
	mu_assert_notnull(elf_bytes, "build non-auditable ELF64");
	buf = rz_buf_new_with_bytes(elf_bytes, elf_sz);
	free(elf_bytes);
	mu_assert_notnull(buf, "RzBuffer for non-auditable ELF64");

	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.sz = elf_sz;
	opt.filename = "synthetic_non_auditable_elf";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open non-auditable ELF64");
	mu_assert_streq(bf->o->info->compiler, "rustc (commit 0123456789abcdef0123456789abcdef01234567)", "windows backslash commit extracted after decoys");
	mu_assert_null(rz_bin_file_rust_auditable_deps(bf), "no .dep-v0 returns NULL");
	sd = rz_bin_object_get_structured_data(bf->o);
	mu_assert_notnull(sd, "structured_data present for plain ELF64");
	sd_json = rz_structured_data_to_json(sd);
	mu_assert_notnull(sd_json, "structured_data JSON for plain ELF64");
	mu_assert_null(strstr(sd_json, "cargo_auditable"), "plain ELF64 omits cargo_auditable key");
	free(sd_json);
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// Tiny/decoy .comment edge cases.
	const char tiny_comment[] = "hi";
	elf_bytes = build_synthetic_elf64_with_section(".comment", (const ut8 *)tiny_comment, sizeof(tiny_comment) - 1, &elf_sz);
	mu_assert_notnull(elf_bytes, "build tiny-comment ELF64");
	buf = rz_buf_new_with_bytes(elf_bytes, elf_sz);
	free(elf_bytes);
	mu_assert_notnull(buf, "RzBuffer for tiny-comment ELF64");

	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.sz = elf_sz;
	opt.filename = "synthetic_tiny_comment_elf";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open tiny-comment ELF64");
	mu_assert_neq(RZ_BIN_LANGUAGE_MASK(bf->o->lang), RZ_BIN_LANGUAGE_RUST, "tiny comment not detected as rust");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	const char decoy_comment[] = "rustc version abc\x01";
	elf_bytes = build_synthetic_elf64_with_section(".comment", (const ut8 *)decoy_comment, sizeof(decoy_comment) - 1, &elf_sz);
	mu_assert_notnull(elf_bytes, "build decoy-comment ELF64");
	buf = rz_buf_new_with_bytes(elf_bytes, elf_sz);
	free(elf_bytes);
	mu_assert_notnull(buf, "RzBuffer for decoy-comment ELF64");

	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.sz = elf_sz;
	opt.filename = "synthetic_decoy_comment_elf";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open decoy-comment ELF64");
	mu_assert_neq(RZ_BIN_LANGUAGE_MASK(bf->o->lang), RZ_BIN_LANGUAGE_RUST, "non-digit rustc version not detected as rust");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

int all_tests() {
	mu_run_test(test_rust_auditable_json_parse);
	mu_run_test(test_rust_types_sdb_load);
	mu_run_test(test_rust_auditable_structured_data);
	return tests_passed != tests_run;
}

mu_main(all_tests)
