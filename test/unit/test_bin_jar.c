// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_core.h>
#include <rz_endian.h>
#include "../../librz/bin/format/java/jar.h"
#include "minunit.h"

typedef struct zip_entry_spec_t {
	const char *name;
	const ut8 *data;
	size_t size;
} ZipEntrySpec;

static ut32 test_crc32(const ut8 *data, size_t len) {
	ut32 crc = 0xffffffffu;
	for (size_t i = 0; i < len; ++i) {
		crc ^= data[i];
		for (int b = 0; b < 8; ++b) {
			crc = (crc & 1) ? (crc >> 1) ^ 0xedb88320u : (crc >> 1);
		}
	}
	return ~crc;
}

/**
 * \brief Build a valid uncompressed (STORED) ZIP archive in memory for pure unit tests.
 */
static RzBuffer *build_stored_zip(const ZipEntrySpec *entries, size_t count) {
	RzBuffer *buf = rz_buf_new_with_bytes(NULL, 0);
	if (!buf) {
		return NULL;
	}
	ut32 *offsets = RZ_NEWS0(ut32, count ? count : 1);
	ut32 *crcs = RZ_NEWS0(ut32, count ? count : 1);
	if (!offsets || !crcs) {
		free(offsets);
		free(crcs);
		rz_buf_free(buf);
		return NULL;
	}
	bool ok = true;
	for (size_t i = 0; i < count && ok; ++i) {
		offsets[i] = (ut32)rz_buf_size(buf);
		crcs[i] = test_crc32(entries[i].data, entries[i].size);
		ut16 nlen = (ut16)strlen(entries[i].name);
		ut8 lfh[30] = { 0 };
		lfh[0] = 'P';
		lfh[1] = 'K';
		lfh[2] = 0x03;
		lfh[3] = 0x04;
		rz_write_le16(lfh + 4, 20);
		rz_write_le32(lfh + 14, crcs[i]);
		rz_write_le32(lfh + 18, (ut32)entries[i].size);
		rz_write_le32(lfh + 22, (ut32)entries[i].size);
		rz_write_le16(lfh + 26, nlen);
		ok = rz_buf_append_bytes(buf, lfh, sizeof(lfh)) &&
			rz_buf_append_bytes(buf, (const ut8 *)entries[i].name, nlen);
		if (ok && entries[i].size > 0) {
			ok = rz_buf_append_bytes(buf, entries[i].data, entries[i].size);
		}
	}
	ut32 cd_off = (ut32)rz_buf_size(buf);
	for (size_t i = 0; i < count && ok; ++i) {
		ut16 nlen = (ut16)strlen(entries[i].name);
		ut8 cdh[46] = { 0 };
		cdh[0] = 'P';
		cdh[1] = 'K';
		cdh[2] = 0x01;
		cdh[3] = 0x02;
		rz_write_le16(cdh + 4, 20);
		rz_write_le16(cdh + 6, 20);
		rz_write_le32(cdh + 16, crcs[i]);
		rz_write_le32(cdh + 20, (ut32)entries[i].size);
		rz_write_le32(cdh + 24, (ut32)entries[i].size);
		rz_write_le16(cdh + 28, nlen);
		rz_write_le32(cdh + 42, offsets[i]);
		ok = rz_buf_append_bytes(buf, cdh, sizeof(cdh)) &&
			rz_buf_append_bytes(buf, (const ut8 *)entries[i].name, nlen);
	}
	if (ok) {
		ut32 cd_size = (ut32)rz_buf_size(buf) - cd_off;
		ut8 eocd[22] = { 0 };
		eocd[0] = 'P';
		eocd[1] = 'K';
		eocd[2] = 0x05;
		eocd[3] = 0x06;
		rz_write_le16(eocd + 8, (ut16)count);
		rz_write_le16(eocd + 10, (ut16)count);
		rz_write_le32(eocd + 12, cd_size);
		rz_write_le32(eocd + 16, cd_off);
		ok = rz_buf_append_bytes(buf, eocd, sizeof(eocd));
	}
	free(offsets);
	free(crcs);
	if (!ok) {
		rz_buf_free(buf);
		return NULL;
	}
	return buf;
}

static bool test_jar_manifest_parser(void) {
	const char *mf1 = "Manifest-Version: 1.0\r\nCreated-By: 17\r\nMain-Class: com.example.\r\n AppMain\r\n";
	char *mc = rz_bin_jar_parse_manifest_main_class((const ut8 *)mf1, strlen(mf1));
	mu_assert_notnull(mc, "Main-Class parsed");
	mu_assert_streq(mc, "com/example/AppMain", "continuation line joined and dots converted");
	free(mc);

	const char *mf2 = "Manifest-Version: 1.0\nName: Foo\n";
	mc = rz_bin_jar_parse_manifest_main_class((const ut8 *)mf2, strlen(mf2));
	mu_assert_null(mc, "missing Main-Class returns NULL");

	mc = rz_bin_jar_parse_manifest_main_class((const ut8 *)"", 0);
	mu_assert_null(mc, "empty manifest returns NULL");
	mu_end;
}

static bool test_jar_check_buffer_negative_and_multiclass(void) {
	// Valid Class A calling B.helper()V (cp_count = 14)
	const ut8 cls_a[] = {
		0xca,
		0xfe,
		0xba,
		0xbe,
		0x00,
		0x00,
		0x00,
		0x34,
		0x00,
		0x0e, // #1..#13
		0x01,
		0x00,
		0x01,
		'A', // #1
		0x07,
		0x00,
		0x01, // #2 Class A
		0x01,
		0x00,
		0x10,
		'j',
		'a',
		'v',
		'a',
		'/',
		'l',
		'a',
		'n',
		'g',
		'/',
		'O',
		'b',
		'j',
		'e',
		'c',
		't', // #3
		0x07,
		0x00,
		0x03, // #4 Class Object
		0x01,
		0x00,
		0x04,
		'm',
		'a',
		'i',
		'n', // #5
		0x01,
		0x00,
		0x16,
		'(',
		'[',
		'L',
		'j',
		'a',
		'v',
		'a',
		'/',
		'l',
		'a',
		'n',
		'g',
		'/',
		'S',
		't',
		'r',
		'i',
		'n',
		'g',
		';',
		')',
		'V', // #6
		0x01,
		0x00,
		0x04,
		'C',
		'o',
		'd',
		'e', // #7
		0x01,
		0x00,
		0x01,
		'B', // #8
		0x07,
		0x00,
		0x08, // #9 Class B
		0x01,
		0x00,
		0x06,
		'h',
		'e',
		'l',
		'p',
		'e',
		'r', // #10
		0x01,
		0x00,
		0x03,
		'(',
		')',
		'V', // #11
		0x0c,
		0x00,
		0x0a,
		0x00,
		0x0b, // #12 NameAndType helper:()V
		0x0a,
		0x00,
		0x09,
		0x00,
		0x0c, // #13 Methodref B.helper()V
		0x00,
		0x21,
		0x00,
		0x02,
		0x00,
		0x04,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x01, // 1 method: main([Ljava/lang/String;)V
		0x00,
		0x09,
		0x00,
		0x05,
		0x00,
		0x06,
		0x00,
		0x01,
		0x00,
		0x07,
		0x00,
		0x00,
		0x00,
		0x10, // Code len=16 (8 + 4 + 2 + 2)
		0x00,
		0x01,
		0x00,
		0x01,
		0x00,
		0x00,
		0x00,
		0x04, // code_length = 4
		0xb8,
		0x00,
		0x0d, // invokestatic #13 (B.helper)
		0xb1, // return
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
	};
	// Valid Class B defining public static void helper() { return; }
	const ut8 cls_b[] = {
		0xca,
		0xfe,
		0xba,
		0xbe,
		0x00,
		0x00,
		0x00,
		0x34,
		0x00,
		0x08, // #1..#7
		0x01,
		0x00,
		0x01,
		'B', // #1
		0x07,
		0x00,
		0x01, // #2 Class B
		0x01,
		0x00,
		0x10,
		'j',
		'a',
		'v',
		'a',
		'/',
		'l',
		'a',
		'n',
		'g',
		'/',
		'O',
		'b',
		'j',
		'e',
		'c',
		't', // #3
		0x07,
		0x00,
		0x03, // #4 Class Object
		0x01,
		0x00,
		0x06,
		'h',
		'e',
		'l',
		'p',
		'e',
		'r', // #5
		0x01,
		0x00,
		0x03,
		'(',
		')',
		'V', // #6
		0x01,
		0x00,
		0x04,
		'C',
		'o',
		'd',
		'e', // #7
		0x00,
		0x21,
		0x00,
		0x02,
		0x00,
		0x04,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x01, // 1 method: helper()V
		0x00,
		0x09,
		0x00,
		0x05,
		0x00,
		0x06,
		0x00,
		0x01,
		0x00,
		0x07,
		0x00,
		0x00,
		0x00,
		0x0d, // Code len=13 (8 + 1 + 2 + 2)
		0x00,
		0x01,
		0x00,
		0x01,
		0x00,
		0x00,
		0x00,
		0x01,
		0xb1, // return
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
	};

	// Negative 1: Plain ZIP with no .class must be rejected
	const ut8 txt[] = "hello";
	ZipEntrySpec plain_specs[] = { { "readme.txt", txt, sizeof(txt) - 1 } };
	RzBuffer *plain_zip = build_stored_zip(plain_specs, 1);
	mu_assert_notnull(plain_zip, "plain zip built");
	mu_assert_false(rz_bin_jar_check_buffer(plain_zip), "plain zip must not match bin_jar");
	rz_buf_free(plain_zip);

	// Negative 2: APK containing classes.dex + .class must be rejected
	ZipEntrySpec apk_specs[] = {
		{ "classes.dex", txt, sizeof(txt) - 1 },
		{ "A.class", cls_a, sizeof(cls_a) },
	};
	RzBuffer *apk_zip = build_stored_zip(apk_specs, 2);
	mu_assert_notnull(apk_zip, "apk zip built");
	mu_assert_false(rz_bin_jar_check_buffer(apk_zip), "APK with classes.dex must not match bin_jar");
	rz_buf_free(apk_zip);

	// Negative 3: Non-ZIP buffer must be rejected
	RzBuffer *raw = rz_buf_new_with_bytes((const ut8 *)"not a zip archive at all!", 25);
	mu_assert_false(rz_bin_jar_check_buffer(raw), "non-zip rejected");
	rz_buf_free(raw);

	// Positive: Multi-class JAR with MANIFEST.MF + A.class + B.class + payload.enc
	const char *manifest = "Manifest-Version: 1.0\r\nMain-Class: A\r\n";
	const ut8 payload[] = "ENCRYPTED_PAYLOAD";
	ZipEntrySpec jar_specs[] = {
		{ "META-INF/MANIFEST.MF", (const ut8 *)manifest, strlen(manifest) },
		{ "A.class", cls_a, sizeof(cls_a) },
		{ "B.class", cls_b, sizeof(cls_b) },
		{ "payload.enc", payload, sizeof(payload) - 1 },
	};
	RzBuffer *jar_buf = build_stored_zip(jar_specs, 4);
	mu_assert_notnull(jar_buf, "jar zip built");
	mu_assert_true(rz_bin_jar_check_buffer(jar_buf), "valid multi-class JAR recognized");

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new failed");
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "test.jar";
	RzBinFile *bf = rz_bin_open_buf(bin, jar_buf, &opt);
	mu_assert_notnull(bf, "rz_bin_open_buf failed");
	mu_assert_streq(bf->o->plugin->name, "jar", "loaded with jar plugin");

	// Verify both classes loaded
	mu_assert_eq(rz_pvector_len(bf->o->classes), 2, "both A and B classes loaded");
	// Verify Main-Class resolved as main entrypoint inside A.class
	const RzBinAddr *main_sym = rz_bin_object_get_special_symbol(bf->o, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	mu_assert_notnull(main_sym, "main symbol resolved");
	// Verify cross-class invokestatic #13 from A.main resolves to B.helper!
	ut64 helper_vaddr = bf->o->plugin->get_offset_at(bf, main_sym->vaddr, 'm', 13);
	mu_assert_neq(helper_vaddr, UT64_MAX, "cross-class call A.main -> B.helper resolved");
	mu_assert_neq(helper_vaddr, main_sym->vaddr, "B.helper address distinct from A.main");

	// Verify enrich_asm at A.main resolves #13 to LB;.helper()V
	char *enriched = bf->o->plugin->enrich_asm(bf, main_sym->vaddr, "invokestatic constant_pool.13", 29);
	mu_assert_notnull(enriched, "jar enrich_asm succeeded");
	mu_assert_streq(enriched, "invokestatic LB;.helper()V", "jar enrich_asm resolved cross-class ref");
	free(enriched);

	// Verify resources (MANIFEST.MF + payload.enc)
	RzPVector *resources = bf->o->plugin->resources(bf);
	mu_assert_notnull(resources, "jar resources returned");
	mu_assert_eq(rz_pvector_len(resources), 2, "2 resources (MANIFEST.MF and payload.enc)");
	rz_pvector_free(resources);

	// Verify SDB summary keys without java_class.* clobbering
	mu_assert_eq(sdb_num_get(bf->sdb, "jar.classes_count"), 2, "jar.classes_count recorded in SDB");
	mu_assert_eq(sdb_num_get(bf->sdb, "jar.resources_count"), 2, "jar.resources_count recorded in SDB");
	mu_assert_null(sdb_const_get(bf->sdb, "java_class.offset"), "per-class SDB keys do not clobber bf->sdb");

	rz_buf_free(jar_buf);
	rz_bin_free(bin);
	mu_end;
}

static bool test_jar_overloaded_imports(void) {
	// Class Overload referencing java/io/PrintStream.println()V and println(Ljava/lang/String;)V
	const ut8 cls_overload[] = {
		0xca,
		0xfe,
		0xba,
		0xbe,
		0x00,
		0x00,
		0x00,
		0x34,
		0x00,
		0x0e, // cp_count = 14 (#1..#13)
		0x01,
		0x00,
		0x08,
		'O',
		'v',
		'e',
		'r',
		'l',
		'o',
		'a',
		'd', // #1
		0x07,
		0x00,
		0x01, // #2 Class Overload
		0x01,
		0x00,
		0x10,
		'j',
		'a',
		'v',
		'a',
		'/',
		'l',
		'a',
		'n',
		'g',
		'/',
		'O',
		'b',
		'j',
		'e',
		'c',
		't', // #3
		0x07,
		0x00,
		0x03, // #4 Class Object
		0x01,
		0x00,
		0x13,
		'j',
		'a',
		'v',
		'a',
		'/',
		'i',
		'o',
		'/',
		'P',
		'r',
		'i',
		'n',
		't',
		'S',
		't',
		'r',
		'e',
		'a',
		'm', // #5
		0x07,
		0x00,
		0x05, // #6 Class PrintStream
		0x01,
		0x00,
		0x07,
		'p',
		'r',
		'i',
		'n',
		't',
		'l',
		'n', // #7
		0x01,
		0x00,
		0x03,
		'(',
		')',
		'V', // #8
		0x01,
		0x00,
		0x15,
		'(',
		'L',
		'j',
		'a',
		'v',
		'a',
		'/',
		'l',
		'a',
		'n',
		'g',
		'/',
		'S',
		't',
		'r',
		'i',
		'n',
		'g',
		';',
		')',
		'V', // #9
		0x0c,
		0x00,
		0x07,
		0x00,
		0x08, // #10 NameAndType println:()V
		0x0c,
		0x00,
		0x07,
		0x00,
		0x09, // #11 NameAndType println:(Ljava/lang/String;)V
		0x0a,
		0x00,
		0x06,
		0x00,
		0x0a, // #12 Methodref PrintStream.println()V
		0x0a,
		0x00,
		0x06,
		0x00,
		0x0b, // #13 Methodref PrintStream.println(Ljava/lang/String;)V
		0x00,
		0x21,
		0x00,
		0x02,
		0x00,
		0x04,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
	};
	ZipEntrySpec specs[] = { { "Overload.class", cls_overload, sizeof(cls_overload) } };
	RzBuffer *jar_buf = build_stored_zip(specs, 1);
	mu_assert_notnull(jar_buf, "overload jar built");

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new failed");
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "overload.jar";
	RzBinFile *bf = rz_bin_open_buf(bin, jar_buf, &opt);
	mu_assert_notnull(bf, "rz_bin_open_buf failed");

	bool saw_void = false, saw_str = false;
	void **it;
	rz_pvector_foreach (bf->o->imports, it) {
		const RzBinImport *imp = *it;
		if (imp->name && !strcmp(imp->name, "println") && imp->descriptor) {
			if (!strcmp(imp->descriptor, "()V")) {
				saw_void = true;
			} else if (!strcmp(imp->descriptor, "(Ljava/lang/String;)V")) {
				saw_str = true;
			}
		}
	}
	mu_assert_true(saw_void, "println()V overload retained");
	mu_assert_true(saw_str, "println(Ljava/lang/String;)V overload retained");

	rz_buf_free(jar_buf);
	rz_bin_free(bin);
	mu_end;
}

static bool test_jar_rebase_loadaddr_and_bounds(void) {
	// Valid Class Rebase with ExceptionTable, LineNumberTable, and SourceFile
	const ut8 cls_rebase[] = {
		0xca,
		0xfe,
		0xba,
		0xbe,
		0x00,
		0x00,
		0x00,
		0x34,
		0x00,
		0x0b, // cp_count = 11 (#1..#10)
		0x01,
		0x00,
		0x06,
		'R',
		'e',
		'b',
		'a',
		's',
		'e', // #1
		0x07,
		0x00,
		0x01, // #2 Class Rebase
		0x01,
		0x00,
		0x10,
		'j',
		'a',
		'v',
		'a',
		'/',
		'l',
		'a',
		'n',
		'g',
		'/',
		'O',
		'b',
		'j',
		'e',
		'c',
		't', // #3
		0x07,
		0x00,
		0x03, // #4 Class Object
		0x01,
		0x00,
		0x04,
		'm',
		'a',
		'i',
		'n', // #5
		0x01,
		0x00,
		0x16,
		'(',
		'[',
		'L',
		'j',
		'a',
		'v',
		'a',
		'/',
		'l',
		'a',
		'n',
		'g',
		'/',
		'S',
		't',
		'r',
		'i',
		'n',
		'g',
		';',
		')',
		'V', // #6
		0x01,
		0x00,
		0x04,
		'C',
		'o',
		'd',
		'e', // #7
		0x01,
		0x00,
		0x0f,
		'L',
		'i',
		'n',
		'e',
		'N',
		'u',
		'm',
		'b',
		'e',
		'r',
		'T',
		'a',
		'b',
		'l',
		'e', // #8
		0x01,
		0x00,
		0x0a,
		'S',
		'o',
		'u',
		'r',
		'c',
		'e',
		'F',
		'i',
		'l',
		'e', // #9
		0x01,
		0x00,
		0x0b,
		'R',
		'e',
		'b',
		'a',
		's',
		'e',
		'.',
		'j',
		'a',
		'v',
		'a', // #10
		0x00,
		0x21,
		0x00,
		0x02,
		0x00,
		0x04,
		0x00,
		0x00, // interfaces = 0
		0x00,
		0x00, // fields = 0
		0x00,
		0x01, // methods = 1
		0x00,
		0x09,
		0x00,
		0x05,
		0x00,
		0x06,
		0x00,
		0x01, // main, 1 attr
		0x00,
		0x07,
		0x00,
		0x00,
		0x00,
		0x24, // Code attr len = 36
		0x00,
		0x01,
		0x00,
		0x01,
		0x00,
		0x00,
		0x00,
		0x04, // max_stack=1, max_locals=1, code_len=4
		0x00,
		0xb1,
		0x57,
		0xb1, // nop; return; pop; return
		0x00,
		0x01, // exception_table_length = 1
		0x00,
		0x00,
		0x00,
		0x02,
		0x00,
		0x02,
		0x00,
		0x00, // [0, 2) -> 2
		0x00,
		0x01, // sub-attrs = 1
		0x00,
		0x08,
		0x00,
		0x00,
		0x00,
		0x06, // LineNumberTable len = 6
		0x00,
		0x01,
		0x00,
		0x00,
		0x00,
		0x2a, // pc 0 -> line 42
		0x00,
		0x01, // class attrs = 1
		0x00,
		0x09,
		0x00,
		0x00,
		0x00,
		0x02,
		0x00,
		0x0a, // SourceFile = Rebase.java
	};
	// Malformed class with oversized Code.code_length (0x00ffffff)
	const ut8 cls_bad_code[] = {
		0xca,
		0xfe,
		0xba,
		0xbe,
		0x00,
		0x00,
		0x00,
		0x34,
		0x00,
		0x08,
		0x01,
		0x00,
		0x03,
		'B',
		'a',
		'd', // #1
		0x07,
		0x00,
		0x01, // #2
		0x01,
		0x00,
		0x10,
		'j',
		'a',
		'v',
		'a',
		'/',
		'l',
		'a',
		'n',
		'g',
		'/',
		'O',
		'b',
		'j',
		'e',
		'c',
		't', // #3
		0x07,
		0x00,
		0x03, // #4
		0x01,
		0x00,
		0x01,
		'f', // #5
		0x01,
		0x00,
		0x03,
		'(',
		')',
		'V', // #6
		0x01,
		0x00,
		0x04,
		'C',
		'o',
		'd',
		'e', // #7
		0x00,
		0x21,
		0x00,
		0x02,
		0x00,
		0x04,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x01,
		0x00,
		0x09,
		0x00,
		0x05,
		0x00,
		0x06,
		0x00,
		0x01,
		0x00,
		0x07,
		0x00,
		0x00,
		0x00,
		0x0d,
		0x00,
		0x01,
		0x00,
		0x01,
		0x00,
		0xff,
		0xff,
		0xff, // oversized code_length
		0xb1,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
		0x00,
	};
	const ut8 res_payload[] = "DATA";
	ZipEntrySpec specs[] = {
		{ "Bad.class", cls_bad_code, sizeof(cls_bad_code) },
		{ "Rebase.class", cls_rebase, sizeof(cls_rebase) },
		{ "res.bin", res_payload, sizeof(res_payload) - 1 },
	};
	RzBuffer *jar_buf = build_stored_zip(specs, 3);
	mu_assert_notnull(jar_buf, "rebase jar built");

	// 1. Rebased open (baseaddr = 0x200000) + non-zero loadaddr (0x5000)
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new failed");
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0x200000, 0x5000, false);
	opt.filename = "rebase.jar";
	RzBinFile *bf = rz_bin_open_buf(bin, jar_buf, &opt);
	mu_assert_notnull(bf, "rz_bin_open_buf rebased failed");
	mu_assert_eq(bf->o->baddr_shift, 0x200000, "baddr_shift matches baseaddr");

	const RzBinAddr *main_sym = rz_bin_object_get_special_symbol(bf->o, RZ_BIN_SPECIAL_SYMBOL_MAIN);
	mu_assert_notnull(main_sym, "main symbol found");
	ut64 main_va = main_sym->vaddr + (ut64)bf->o->baddr_shift;
	mu_assert_true(main_va > 0x210000, "rebased main_va shifted by baseaddr");

	// get_offset_at at rebased VA returns shifted vaddr
	ut64 cp_va = bf->o->plugin->get_offset_at(bf, main_va, 'c', 10);
	mu_assert_neq(cp_va, UT64_MAX, "get_offset_at succeeded at rebased VA");
	mu_assert_true(cp_va >= 0x210000 && cp_va < main_va, "get_offset_at returned rebased CP vaddr");

	// enrich_asm at rebased VA succeeds
	char *enriched = bf->o->plugin->enrich_asm(bf, main_va, "ldc constant_pool.10", 20);
	mu_assert_notnull(enriched, "enrich_asm succeeded at rebased VA");
	mu_assert_streq(enriched, "ldc Rebase.java", "enrich_asm resolved UTF8 at rebased VA");
	free(enriched);

	// lines at rebased VA resolve line 42
	mu_assert_notnull(bf->o->lines, "jar lines present");
	const RzBinSourceLineSample *sample = rz_bin_source_line_info_get_first_at(bf->o->lines, main_va);
	mu_assert_notnull(sample, "source line sample found at rebased VA");
	mu_assert_eq(sample->line, 42, "source line 42 matches at rebased VA");

	// trycatch shifted to rebased VA
	RzPVector *tcs = rz_bin_file_get_trycatch(bf);
	mu_assert_notnull(tcs, "trycatch vector present");
	mu_assert_eq(rz_pvector_len(tcs), 1, "1 trycatch entry");
	const RzBinTrycatch *tc = rz_pvector_at(tcs, 0);
	mu_assert_eq(tc->from, main_va, "trycatch from matches rebased VA");
	mu_assert_eq(tc->handler, main_va + 2, "trycatch handler matches rebased VA");

	// resource vaddr shifted by baseaddr
	mu_assert_eq(rz_pvector_len(bf->o->resources), 1, "1 resource");
	const RzBinResource *res = rz_pvector_at(bf->o->resources, 0);
	mu_assert_neq(res->vaddr, UT64_MAX, "resource mapped");
	mu_assert_true(res->vaddr >= 0x210000, "resource vaddr shifted by baseaddr");

	// vfile maps must NOT have loadaddr (0x5000) added to paddr, and no oversized RX map exists
	bool saw_zero_paddr_vmap = false;
	bool saw_res_zero_paddr = false;
	void **it;
	rz_pvector_foreach (bf->o->maps, it) {
		const RzBinMap *m = *it;
		if (m->vfile_name && !strcmp(m->vfile_name, RZ_JAR_VFILE_CLASSES) && m->paddr == 0) {
			saw_zero_paddr_vmap = true;
		}
		if (m->vfile_name && !strcmp(m->vfile_name, RZ_JAR_VFILE_RESOURCES) && m->paddr == 0) {
			saw_res_zero_paddr = true;
		}
		if (m->perm & RZ_PERM_X) {
			mu_assert_true(m->vsize <= sizeof(cls_rebase), "RX map bounded to owning class size");
		}
	}
	mu_assert_true(saw_zero_paddr_vmap, "jar.classes vfile map starts at paddr 0 under loadaddr != 0");
	mu_assert_true(saw_res_zero_paddr, "jar.resources vfile map starts at paddr 0 under loadaddr != 0");

	rz_buf_free(jar_buf);
	rz_bin_free(bin);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_jar_manifest_parser);
	mu_run_test(test_jar_check_buffer_negative_and_multiclass);
	mu_run_test(test_jar_overloaded_imports);
	mu_run_test(test_jar_rebase_loadaddr_and_bounds);
	return tests_passed != tests_run;
}

mu_main(all_tests)
