// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "minunit.h"

static void append_u8_entry(RzBuffer *b, const char *name, const ut8 *data, size_t len, bool with_crc, ut32 crc) {
	rz_buf_append_bytes(b, (const ut8 *)name, strlen(name) + 1);
	ut8 le64[8];
	rz_write_le64(le64, len);
	rz_buf_append_bytes(b, le64, sizeof(le64));
	if (with_crc) {
		ut8 le32[4];
		rz_write_le32(le32, crc);
		rz_buf_append_bytes(b, le32, sizeof(le32));
	}
	if (len > 0) {
		rz_buf_append_bytes(b, data, len);
	}
}

static void append_u16_entry(RzBuffer *b, const ut16 *name, size_t name_units, const ut8 *data, size_t len) {
	for (size_t i = 0; i < name_units; i++) {
		ut8 le16[2];
		rz_write_le16(le16, name[i]);
		rz_buf_append_bytes(b, le16, sizeof(le16));
	}
	ut8 nul[2] = { 0, 0 };
	rz_buf_append_bytes(b, nul, sizeof(nul));
	ut8 le64[8];
	rz_write_le64(le64, len);
	rz_buf_append_bytes(b, le64, sizeof(le64));
	if (len > 0) {
		rz_buf_append_bytes(b, data, len);
	}
}

static RzBuffer *build_nuitka_kay_zstd(void) {
	// Zstd-compressed UTF-16LE Nuitka v2 stream with 2 entries ("app.exe" + "sub\\helper.pyd") + double-NUL EOF
	static const ut8 comp[] = {
		0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x68, 0x2d, 0x03, 0x00, 0x52, 0xc6, 0x16,
		0x20, 0xb0, 0xa9, 0x03, 0x2c, 0x48, 0x92, 0x24, 0xc9, 0x44, 0x3e, 0xd6,
		0x10, 0x4f, 0x2e, 0x6c, 0x4f, 0xc6, 0x4c, 0x8c, 0xd9, 0xd6, 0xc8, 0x12,
		0xd4, 0xd8, 0x8b, 0xbb, 0x1c, 0x94, 0x40, 0x94, 0x02, 0x7f, 0xc5, 0x56,
		0x9d, 0x4b, 0x6b, 0x3b, 0x8a, 0x7b, 0x62, 0x89, 0xc8, 0x06, 0xf9, 0xe0,
		0x3f, 0x7d, 0x7d, 0xdf, 0x9d, 0x3a, 0xbf, 0x3f, 0x9d, 0x2f, 0x1d, 0xfa,
		0xfc, 0xf5, 0xaa, 0x78, 0x0b, 0xe2, 0xbc, 0xb8, 0xb0, 0x81, 0x1b, 0xe3,
		0xdb, 0x77, 0x30, 0x86, 0x54, 0xf6, 0x49, 0x2c, 0x6d, 0x03, 0x2e, 0xfc,
		0xe7, 0x63, 0xe7, 0xbb, 0xf7, 0xfb, 0x51, 0x02, 0x00, 0x0d, 0x06, 0x34,
		0x80, 0x30
	};
	RzBuffer *b = rz_buf_new_with_bytes(NULL, 0);
	ut8 pad[32] = { 0 };
	rz_buf_append_bytes(b, pad, sizeof(pad));
	rz_buf_append_bytes(b, (const ut8 *)"KAY", 3);
	rz_buf_append_bytes(b, comp, sizeof(comp));
	return b;
}

static RzBuffer *build_nuitka_kax_raw(void) {
	RzBuffer *b = rz_buf_new_with_bytes(NULL, 0);
	rz_buf_append_bytes(b, (const ut8 *)"KAX", 3);
	const char *name = "main.bin";
	const char *data = "ELF_NUITKA_RAW_PAYLOAD";
	rz_buf_append_bytes(b, (const ut8 *)name, strlen(name) + 1);
	ut8 u8[8];
	rz_write_le64(u8, strlen(data));
	rz_buf_append_bytes(b, u8, 8);
	rz_buf_append_bytes(b, (const ut8 *)data, strlen(data));
	ut8 nul = 0;
	rz_buf_append_bytes(b, &nul, 1);
	return b;
}

static bool test_nuitka_xtr_plugin(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nuitka", NULL);
	mu_assert_notnull(xtr, "xtr.nuitka registered");

	// 1. KAY (zstd-compressed UTF-16LE)
	RzBuffer *b = build_nuitka_kay_zstd();
	mu_assert_true(xtr->check_buffer(b), "check_buffer detects KAY zstd");
	RzBinFile bf = { 0 };
	bf.buf = b;
	bin->cur = &bf;
	mu_assert_true(xtr->load(bin), "load KAY succeeded");
	mu_assert_ptreq(bf.curxtr, xtr, "load sets curxtr");
	mu_assert_true(xtr->load(bin), "repeated load KAY does not leak");
	mu_assert_eq(xtr->size(bin), 2, "2 entries in KAY");

	RzList *all = xtr->extractall_from_buffer(bin, b);
	mu_assert_notnull(all, "extractall KAY");
	mu_assert_eq(rz_list_length(all), 2, "extracted 2 entries");

	RzBinXtrData *d0 = rz_list_get_n(all, 0);
	mu_assert_streq(d0->metadata->libname, "app.exe", "entry 0 name");
	ut8 out0[64] = { 0 };
	rz_buf_read_at(d0->buf, 0, out0, RZ_MIN(sizeof(out0) - 1, rz_buf_size(d0->buf)));
	mu_assert_streq((const char *)out0, "MZ_NUITKA_APP_EXE_PAYLOAD", "entry 0 content");

	RzBinXtrData *d1 = rz_list_get_n(all, 1);
	mu_assert_streq(d1->metadata->libname, "helper.pyd", "entry 1 sanitized basename");
	RzBinXtrData *one = xtr->extract_from_buffer(bin, b, 1);
	mu_assert_notnull(one, "oneshot idx 1");
	rz_bin_xtrdata_free(one);
	mu_assert_null(xtr->extract_from_buffer(bin, b, 9), "oob idx NULL");

	rz_list_free(all);
	xtr->destroy(bin);
	rz_buf_free(b);

	// 2. KAX (uncompressed UTF-8)
	RzBuffer *raw = build_nuitka_kax_raw();
	mu_assert_true(xtr->check_buffer(raw), "check_buffer detects KAX raw");
	bf.buf = raw;
	mu_assert_true(xtr->load(bin), "load KAX succeeded");
	mu_assert_eq(xtr->size(bin), 1, "1 entry in KAX");
	RzBinXtrData *r0 = xtr->extract_from_buffer(bin, raw, 0);
	mu_assert_notnull(r0, "extract KAX entry 0");
	mu_assert_streq(r0->metadata->libname, "main.bin", "KAX entry name");
	rz_bin_xtrdata_free(r0);
	xtr->destroy(bin);
	rz_buf_free(raw);

	// 3. Negative check
	RzBuffer *neg = rz_buf_new_with_bytes((const ut8 *)"not a nuitka archive", 20);
	mu_assert_false(xtr->check_buffer(neg), "negative check");
	rz_buf_free(neg);

	bin->cur = NULL;
	rz_bin_free(bin);
	mu_end;
}

static bool test_nuitka_v1_v2_crc_tie(void) {
	RzBin *bin = rz_bin_new();
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nuitka", NULL);
	mu_assert_notnull(xtr, "xtr.nuitka registered");

	// Multi-entry v1 (no CRC): second entry name >= 5 chars forces crc_ok && nocrc_ok tie
	RzBuffer *v1 = rz_buf_new_with_bytes((const ut8 *)"KAX", 3);
	append_u8_entry(v1, "first.py", (const ut8 *)"HELLO", 5, false, 0);
	append_u8_entry(v1, "second_file.py", (const ut8 *)"WORLD", 5, false, 0);
	ut8 nul = 0;
	rz_buf_append_bytes(v1, &nul, 1);

	RzList *all_v1 = xtr->extractall_from_buffer(bin, v1);
	mu_assert_notnull(all_v1, "extractall multi-entry v1");
	mu_assert_eq(rz_list_length(all_v1), 2, "2 entries in v1");
	RzBinXtrData *v1_0 = rz_list_get_n(all_v1, 0);
	RzBinXtrData *v1_1 = rz_list_get_n(all_v1, 1);
	char buf[16] = { 0 };
	rz_buf_read_at(v1_0->buf, 0, (ut8 *)buf, 5);
	mu_assert_streq(buf, "HELLO", "v1 entry 0 intact");
	mu_assert_streq(v1_1->metadata->libname, "second_file.py", "v1 entry 1 name intact");
	memset(buf, 0, sizeof(buf));
	rz_buf_read_at(v1_1->buf, 0, (ut8 *)buf, 5);
	mu_assert_streq(buf, "WORLD", "v1 entry 1 intact");
	rz_list_free(all_v1);
	rz_buf_free(v1);

	// Multi-entry v2 (with valid CRC32 = 0xc1446436 for "HELLO"): pos+esz lands on printable 'O'
	RzBuffer *v2 = rz_buf_new_with_bytes((const ut8 *)"KAX", 3);
	append_u8_entry(v2, "first.py", (const ut8 *)"HELLO", 5, true, 0xc1446436U);
	append_u8_entry(v2, "second_file.py", (const ut8 *)"", 0, true, 0x00000000U);
	rz_buf_append_bytes(v2, &nul, 1);

	RzList *all_v2 = xtr->extractall_from_buffer(bin, v2);
	mu_assert_notnull(all_v2, "extractall multi-entry v2 tie");
	mu_assert_eq(rz_list_length(all_v2), 2, "2 entries in v2");
	RzBinXtrData *v2_0 = rz_list_get_n(all_v2, 0);
	memset(buf, 0, sizeof(buf));
	rz_buf_read_at(v2_0->buf, 0, (ut8 *)buf, 5);
	mu_assert_streq(buf, "HELLO", "v2 entry 0 intact");
	rz_list_free(all_v2);
	rz_buf_free(v2);

	// Single-entry v1 with >= 4 trailing NUL bytes
	RzBuffer *pad_v1 = rz_buf_new_with_bytes((const ut8 *)"KAX", 3);
	append_u8_entry(pad_v1, "only.bin", (const ut8 *)"ABCDE", 5, false, 0);
	ut8 zpad[8] = { 0 };
	rz_buf_append_bytes(pad_v1, zpad, sizeof(zpad));
	RzBinXtrData *p0 = xtr->extract_from_buffer(bin, pad_v1, 0);
	mu_assert_notnull(p0, "padded single-entry v1");
	memset(buf, 0, sizeof(buf));
	rz_buf_read_at(p0->buf, 0, (ut8 *)buf, 5);
	mu_assert_streq(buf, "ABCDE", "padded v1 entry intact");
	rz_bin_xtrdata_free(p0);
	rz_buf_free(pad_v1);

	rz_bin_free(bin);
	mu_end;
}

static bool test_nuitka_zstd_eof_drain_and_error(void) {
	RzBin *bin = rz_bin_new();
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nuitka", NULL);
	mu_assert_notnull(xtr, "xtr.nuitka registered");

	// 63-byte zstd frame expanding to 200041 bytes (> ZSTD_DStreamOutSize): "big.bin" + "tail.txt"
	static const ut8 comp_large[] = {
		0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x68, 0xb4, 0x00, 0x00, 0x68, 0x62, 0x69,
		0x67, 0x2e, 0x62, 0x69, 0x6e, 0x00, 0x40, 0x0d, 0x03, 0x00, 0x41, 0x02,
		0x00, 0xec, 0xff, 0x20, 0x05, 0x0b, 0x92, 0xed, 0x00, 0x00, 0x98, 0x74,
		0x61, 0x69, 0x6c, 0x2e, 0x74, 0x78, 0x74, 0x00, 0x07, 0x00, 0x54, 0x41,
		0x49, 0x4c, 0x5f, 0x4f, 0x4b, 0x00, 0x02, 0x00, 0xee, 0xe0, 0x4d, 0x0d,
		0x39, 0x08, 0x02
	};
	RzBuffer *large = rz_buf_new_with_bytes((const ut8 *)"KAY", 3);
	rz_buf_append_bytes(large, comp_large, sizeof(comp_large));
	mu_assert_true(xtr->check_buffer(large), "check_buffer detects large KAY");
	RzList *all = xtr->extractall_from_buffer(bin, large);
	mu_assert_notnull(all, "extractall large KAY");
	mu_assert_eq(rz_list_length(all), 2, "both entries drained past EOF");
	RzBinXtrData *d0 = rz_list_get_n(all, 0);
	RzBinXtrData *d1 = rz_list_get_n(all, 1);
	mu_assert_eq(d0->size, 200000, "big.bin full size");
	mu_assert_streq(d1->metadata->libname, "tail.txt", "tail entry name");
	char tail[16] = { 0 };
	rz_buf_read_at(d1->buf, 0, (ut8 *)tail, 7);
	mu_assert_streq(tail, "TAIL_OK", "tail entry content");
	rz_list_free(all);
	rz_buf_free(large);

	// Truncated zstd frame must be rejected (no partial return)
	RzBuffer *trunc = rz_buf_new_with_bytes((const ut8 *)"KAY", 3);
	rz_buf_append_bytes(trunc, comp_large, 30);
	mu_assert_null(xtr->extractall_from_buffer(bin, trunc), "truncated KAY returns NULL");
	rz_buf_free(trunc);

	rz_bin_free(bin);
	mu_end;
}

static bool test_nuitka_paths_empty_and_boundaries(void) {
	RzBin *bin = rz_bin_new();
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nuitka", NULL);
	mu_assert_notnull(xtr, "xtr.nuitka registered");
	ut8 nul = 0;

	// Non-ASCII UTF-8 filename + 0-byte first entry
	RzBuffer *u8 = rz_buf_new_with_bytes((const ut8 *)"KAX", 3);
	append_u8_entry(u8, "__init__.py", NULL, 0, false, 0);
	append_u8_entry(u8, "caf\xc3\xa9.py", (const ut8 *)"OK", 2, false, 0);
	rz_buf_append_bytes(u8, &nul, 1);
	mu_assert_true(xtr->check_buffer(u8), "check_buffer accepts 0-byte first entry + UTF-8");
	RzList *all_u8 = xtr->extractall_from_buffer(bin, u8);
	mu_assert_notnull(all_u8, "extractall UTF-8 + empty");
	mu_assert_eq(rz_list_length(all_u8), 2, "2 UTF-8 entries");
	mu_assert_streq(((RzBinXtrData *)rz_list_get_n(all_u8, 0))->metadata->libname, "__init__.py", "empty entry name");
	mu_assert_streq(((RzBinXtrData *)rz_list_get_n(all_u8, 1))->metadata->libname, "caf\xc3\xa9.py", "UTF-8 entry name");
	rz_list_free(all_u8);
	rz_buf_free(u8);

	// 1-char UTF-16LE first filename + non-ASCII UTF-16LE char sanitized to '_'
	RzBuffer *u16 = rz_buf_new_with_bytes((const ut8 *)"KAX", 3);
	const ut16 n1[] = { 'a' };
	const ut16 n2[] = { 'x', 0x00e9, '*', '?', 'y' };
	append_u16_entry(u16, n1, 1, (const ut8 *)"Z", 1);
	append_u16_entry(u16, n2, 5, (const ut8 *)"W", 1);
	ut8 nul16[2] = { 0, 0 };
	rz_buf_append_bytes(u16, nul16, 2);
	mu_assert_true(xtr->check_buffer(u16), "check_buffer accepts 1-char UTF-16LE");
	RzList *all_u16 = xtr->extractall_from_buffer(bin, u16);
	mu_assert_notnull(all_u16, "extractall 1-char UTF-16LE");
	mu_assert_eq(rz_list_length(all_u16), 2, "2 UTF-16LE entries");
	mu_assert_streq(((RzBinXtrData *)rz_list_get_n(all_u16, 0))->metadata->libname, "a", "1-char UTF-16LE name");
	mu_assert_streq(((RzBinXtrData *)rz_list_get_n(all_u16, 1))->metadata->libname, "x___y", "Windows-invalid chars sanitized");
	rz_list_free(all_u16);
	rz_buf_free(u16);

	// Bogus KAX / KAY before a real KAX must not hijack or shadow it
	static const ut8 bogus[] = {
		'K', 'A', 'X', 'a', 'b', 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 'X', 'Y',
		'K', 'A', 'Y', 0x28, 0xb5, 0x2f, 0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	};
	RzBuffer *bogus_only = rz_buf_new_with_bytes(bogus, sizeof(bogus));
	mu_assert_false(xtr->check_buffer(bogus_only), "bogus KAX/KAY rejected");
	rz_buf_append_bytes(bogus_only, (const ut8 *)"KAX", 3);
	append_u8_entry(bogus_only, "real.bin", (const ut8 *)"GOOD", 4, false, 0);
	rz_buf_append_bytes(bogus_only, &nul, 1);
	mu_assert_true(xtr->check_buffer(bogus_only), "real KAX after bogus hits detected");
	RzBinXtrData *rd = xtr->extract_from_buffer(bin, bogus_only, 0);
	mu_assert_notnull(rd, "real KAX after bogus hits extracted");
	mu_assert_streq(rd->metadata->libname, "real.bin", "real entry name");
	rz_bin_xtrdata_free(rd);
	rz_buf_free(bogus_only);

	// KAX header crossing 4 MB scan chunk boundary
	const size_t pad_len = (4 * 1024 * 1024) - 10;
	ut8 *big_pad = calloc(1, pad_len);
	mu_assert_notnull(big_pad, "calloc 4MB pad");
	RzBuffer *boundary = rz_buf_new_with_pointers(big_pad, pad_len, true);
	rz_buf_append_bytes(boundary, (const ut8 *)"KAX", 3);
	append_u8_entry(boundary, "cross_chunk_boundary_entry.bin", (const ut8 *)"HI", 2, false, 0);
	rz_buf_append_bytes(boundary, &nul, 1);
	mu_assert_true(xtr->check_buffer(boundary), "KAX crossing 4MB boundary detected");
	rz_buf_free(boundary);

	rz_bin_free(bin);
	mu_end;
}

static bool test_nuitka_no_xtr_obj_cache(void) {
	RzBin *bin = rz_bin_new();
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nuitka", NULL);
	mu_assert_notnull(xtr, "xtr.nuitka registered");

	RzBuffer *raw = build_nuitka_kax_raw();
	RzBinFile bf = { 0 };
	void *sentinel = (void *)(uintptr_t)0x1234;
	bf.xtr_obj = sentinel;
	bin->cur = &bf;

	RzList *all = xtr->extractall_from_buffer(bin, raw);
	mu_assert_notnull(all, "extractall ignores foreign xtr_obj");
	mu_assert_ptreq(bf.xtr_obj, sentinel, "foreign xtr_obj untouched");
	rz_list_free(all);

	RzBinXtrData *one = xtr->extract_from_buffer(bin, raw, 0);
	mu_assert_notnull(one, "extract_from_buffer ignores foreign xtr_obj");
	mu_assert_ptreq(bf.xtr_obj, sentinel, "foreign xtr_obj still untouched");
	rz_bin_xtrdata_free(one);

	bf.buf = raw;
	mu_assert_false(xtr->load(bin), "load refuses unowned foreign xtr_obj");
	mu_assert_eq(xtr->size(bin), 0, "size ignores unowned foreign xtr_obj");
	xtr->destroy(bin);
	mu_assert_ptreq(bf.xtr_obj, sentinel, "destroy preserves unowned foreign xtr_obj");

	RzBinXtrPlugin other_xtr = { .name = "xtr.other" };
	bf.curxtr = &other_xtr;
	mu_assert_false(xtr->load(bin), "load refuses foreign curxtr");
	mu_assert_eq(xtr->size(bin), 0, "size ignores foreign curxtr");
	xtr->destroy(bin);
	mu_assert_ptreq(bf.xtr_obj, sentinel, "destroy preserves foreign xtr_obj");

	bf.curxtr = NULL;
	bf.xtr_obj = NULL;
	bin->cur = NULL;
	rz_buf_free(raw);
	rz_bin_free(bin);
	mu_end;
}

static RzBuffer *build_minimal_pe64(void) {
	ut8 pe[0x220] = { 0 };
	pe[0] = 'M';
	pe[1] = 'Z';
	rz_write_le32(pe + 0x3c, 0x40);
	memcpy(pe + 0x40, "PE\0\0", 4);
	rz_write_le16(pe + 0x44, 0x8664); // AMD64
	rz_write_le16(pe + 0x46, 1); // NumberOfSections
	rz_write_le16(pe + 0x54, 0xf0); // SizeOfOptionalHeader
	rz_write_le16(pe + 0x56, 0x0022); // Characteristics
	rz_write_le16(pe + 0x58, 0x020b); // PE32+ Magic
	rz_write_le32(pe + 0x68, 0x1000); // AddressOfEntryPoint
	rz_write_le64(pe + 0x70, 0x140000000ULL); // ImageBase
	rz_write_le32(pe + 0x78, 0x1000); // SectionAlignment
	rz_write_le32(pe + 0x7c, 0x200); // FileAlignment
	rz_write_le32(pe + 0x90, 0x2000); // SizeOfImage
	rz_write_le32(pe + 0x94, 0x200); // SizeOfHeaders
	rz_write_le16(pe + 0x9c, 3); // CUI Subsystem
	rz_write_le32(pe + 0xc4, 16); // NumberOfRvaAndSizes
	memcpy(pe + 0x148, ".text", 5);
	rz_write_le32(pe + 0x150, 0x20); // VirtualSize
	rz_write_le32(pe + 0x154, 0x1000); // VirtualAddress
	rz_write_le32(pe + 0x158, 0x20); // SizeOfRawData
	rz_write_le32(pe + 0x15c, 0x200); // PointerToRawData
	rz_write_le32(pe + 0x16c, 0x60000020); // Characteristics
	pe[0x200] = 0x90;
	pe[0x201] = 0xc3;
	return rz_buf_new_with_bytes(pe, sizeof(pe));
}

static bool test_nuitka_trailer_pe_and_linear_scan(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nuitka", NULL);
	mu_assert_notnull(xtr, "xtr.nuitka registered");

	// 1. Plain PE64 without .rsrc or overlay rejected via header fast path
	RzBuffer *pe64 = build_minimal_pe64();
	mu_assert_notnull(pe64, "create pe64");
	mu_assert_false(xtr->check_buffer(pe64), "plain PE64 rejected");

	// 2. Real PE64 entry in PE64 Nuitka overlay preserves o->info->{arch,bits}
	ut64 pe_sz = rz_buf_size(pe64);
	ut8 *pe_bytes = malloc((size_t)pe_sz);
	mu_assert_notnull(pe_bytes, "alloc pe_bytes");
	mu_assert_eq(rz_buf_read_at(pe64, 0, pe_bytes, pe_sz), (st64)pe_sz, "read pe64");

	RzBuffer *b = rz_buf_new_with_bytes(pe_bytes, pe_sz);
	rz_buf_append_bytes(b, (const ut8 *)"KAX", 3);
	append_u8_entry(b, "app.exe", pe_bytes, (size_t)pe_sz, false, 0);
	free(pe_bytes);
	ut8 nul = 0;
	rz_buf_append_bytes(b, &nul, 1);

	bin->use_xtr = true;
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "nuitka_pe64.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, b, &opt);
	mu_assert_notnull(bf, "open nuitka pe64 bundle");
	RzBinXtrData *d0 = rz_list_get_n(bf->xtr_data, 0);
	mu_assert_notnull(d0, "entry 0 present");
	mu_assert_streq(d0->metadata->arch, "x86", "PE64 entry arch detected");
	mu_assert_eq(d0->metadata->bits, 64, "PE64 entry bits detected");

	mu_assert_true(rz_bin_file_set_xtr_data_as_current_obj(bin, bf, &opt.obj_opts, d0),
		"load extracted PE64 entry");
	mu_assert_notnull(bf->o, "bin object created");
	mu_assert_notnull(bf->o->info, "bin info created");
	mu_assert_streq(bf->o->info->arch, "x86", "o->info->arch preserved");
	mu_assert_eq(bf->o->info->bits, 64, "o->info->bits preserved");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(b);
	rz_buf_free(pe64);

	// 3. EOF 8-byte payload-size trailer locates container past 8 MB front scan cap
	const size_t huge_pad_sz = (8 * 1024 * 1024) + 64;
	ut8 *huge_pad = calloc(1, huge_pad_sz);
	mu_assert_notnull(huge_pad, "calloc 8MB+ pad");
	RzBuffer *tr = rz_buf_new_with_pointers(huge_pad, huge_pad_sz, true);
	ut64 start_off = rz_buf_size(tr);
	rz_buf_append_bytes(tr, (const ut8 *)"KAX", 3);
	append_u8_entry(tr, "tail.bin", (const ut8 *)"DATA", 4, false, 0);
	rz_buf_append_bytes(tr, &nul, 1);
	ut64 payload_sz = rz_buf_size(tr) - start_off;
	ut8 le64[8];
	rz_write_le64(le64, payload_sz);
	rz_buf_append_bytes(tr, le64, sizeof(le64));
	mu_assert_true(xtr->check_buffer(tr), "EOF trailer finds container past 8MB cap");
	RzBinXtrData *td = xtr->extract_from_buffer(bin, tr, 0);
	mu_assert_notnull(td, "extract via EOF trailer");
	mu_assert_streq(td->metadata->libname, "tail.bin", "EOF trailer entry name");
	rz_bin_xtrdata_free(td);
	rz_buf_free(tr);

	// 4. Many bogus KAX occurrences (O(N^2) regression guard)
	const size_t n_decoys = 16384;
	ut8 *storm = malloc(n_decoys * 4);
	mu_assert_notnull(storm, "malloc KAX storm");
	for (size_t i = 0; i < n_decoys; i++) {
		storm[i * 4 + 0] = 'K';
		storm[i * 4 + 1] = 'A';
		storm[i * 4 + 2] = 'X';
		storm[i * 4 + 3] = 0x01;
	}
	RzBuffer *sb = rz_buf_new_with_pointers(storm, n_decoys * 4, true);
	mu_assert_false(xtr->check_buffer(sb), "KAX decoy storm rejected cleanly");
	rz_buf_free(sb);

	rz_bin_free(bin);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_nuitka_xtr_plugin);
	mu_run_test(test_nuitka_v1_v2_crc_tie);
	mu_run_test(test_nuitka_zstd_eof_drain_and_error);
	mu_run_test(test_nuitka_paths_empty_and_boundaries);
	mu_run_test(test_nuitka_no_xtr_obj_cache);
	mu_run_test(test_nuitka_trailer_pe_and_linear_scan);
	return tests_passed != tests_run;
}

mu_main(all_tests)
