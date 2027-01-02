// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "minunit.h"

/* Non-solid LZMA+BCJ NSIS-2 ANSI archive: sub\hello.txt, sub\mod.dll (PE32), and 1 unreferenced block */
static const ut8 nsis_lzma_bcj_fixture[212] = {
	0x04,
	0x00,
	0x00,
	0x00,
	0xef,
	0xbe,
	0xad,
	0xde,
	0x4e,
	0x75,
	0x6c,
	0x6c,
	0x73,
	0x6f,
	0x66,
	0x74,
	0x49,
	0x6e,
	0x73,
	0x74,
	0x9b,
	0x01,
	0x00,
	0x00,
	0xd4,
	0x00,
	0x00,
	0x00,
	0x49,
	0x00,
	0x00,
	0x80,
	0x01,
	0x5d,
	0x00,
	0x00,
	0x01,
	0x00,
	0x00,
	0x00,
	0x6e,
	0x00,
	0x73,
	0xf8,
	0x10,
	0x15,
	0x10,
	0x1a,
	0x10,
	0x87,
	0x63,
	0x23,
	0x02,
	0x9a,
	0x43,
	0x64,
	0xa2,
	0xc6,
	0xcc,
	0xb1,
	0x1d,
	0x5d,
	0x51,
	0xe9,
	0xc9,
	0xd0,
	0xb4,
	0xc2,
	0x0d,
	0xe3,
	0x87,
	0xe3,
	0x0f,
	0x0a,
	0x85,
	0xf6,
	0x8a,
	0x27,
	0x94,
	0x99,
	0xa5,
	0x96,
	0x06,
	0x24,
	0xcf,
	0x9e,
	0x08,
	0xe9,
	0x28,
	0x82,
	0x14,
	0x48,
	0x49,
	0x13,
	0x28,
	0x36,
	0xd4,
	0x82,
	0x4b,
	0xff,
	0xff,
	0xa2,
	0xaa,
	0x80,
	0x00,
	0x2a,
	0x00,
	0x00,
	0x80,
	0x00,
	0x5d,
	0x00,
	0x00,
	0x01,
	0x00,
	0x00,
	0x24,
	0x19,
	0x49,
	0x98,
	0x6f,
	0x10,
	0x15,
	0x88,
	0x4c,
	0x89,
	0xfc,
	0x99,
	0xbf,
	0x0b,
	0x1f,
	0x8b,
	0x15,
	0xdc,
	0x19,
	0xb0,
	0xb0,
	0x5c,
	0xf8,
	0x5f,
	0x11,
	0x40,
	0x56,
	0x59,
	0x57,
	0x8b,
	0xff,
	0xfe,
	0x14,
	0x20,
	0x00,
	0x24,
	0x00,
	0x00,
	0x80,
	0x01,
	0x5d,
	0x00,
	0x00,
	0x01,
	0x00,
	0x00,
	0x26,
	0x96,
	0x7c,
	0x1b,
	0x8c,
	0xab,
	0x3e,
	0x03,
	0x7b,
	0xbd,
	0xa5,
	0x02,
	0x70,
	0x89,
	0x06,
	0x6c,
	0x2d,
	0x22,
	0x57,
	0x96,
	0xae,
	0x71,
	0xd3,
	0x5f,
	0xff,
	0xf8,
	0xd5,
	0x60,
	0x00,
	0x11,
	0x00,
	0x00,
	0x00,
	0x48,
	0x49,
	0x44,
	0x44,
	0x45,
	0x4e,
	0x5f,
	0x53,
	0x54,
	0x41,
	0x47,
	0x45,
	0x5f,
	0x42,
	0x4c,
	0x4f,
	0x42,
};

/* Solid LZMA NSIS-2 ANSI archive: sub\hello.txt and sub\mod.dll (PE32) */
static const ut8 nsis_solid_lzma_fixture[150] = {
	0x04,
	0x00,
	0x00,
	0x00,
	0xef,
	0xbe,
	0xad,
	0xde,
	0x4e,
	0x75,
	0x6c,
	0x6c,
	0x73,
	0x6f,
	0x66,
	0x74,
	0x49,
	0x6e,
	0x73,
	0x74,
	0x9b,
	0x01,
	0x00,
	0x00,
	0x96,
	0x00,
	0x00,
	0x00,
	0x5d,
	0x00,
	0x00,
	0x01,
	0x00,
	0x00,
	0x4d,
	0x80,
	0x3c,
	0x1a,
	0xa5,
	0x7e,
	0xc8,
	0x1a,
	0x64,
	0xf3,
	0xd4,
	0xd0,
	0x64,
	0x67,
	0x25,
	0xc8,
	0xb4,
	0x09,
	0x65,
	0x93,
	0x2a,
	0x02,
	0x6c,
	0x72,
	0x27,
	0x0e,
	0xc9,
	0x5f,
	0x04,
	0x24,
	0x08,
	0xb3,
	0x11,
	0xc6,
	0xf3,
	0xac,
	0xa6,
	0x68,
	0x05,
	0x7d,
	0xd4,
	0x97,
	0x3e,
	0x60,
	0x7b,
	0xf7,
	0xec,
	0x72,
	0xd3,
	0x5e,
	0xbb,
	0xc1,
	0xcc,
	0x00,
	0xeb,
	0x04,
	0xcf,
	0x20,
	0xbb,
	0xf0,
	0x66,
	0x61,
	0x82,
	0xf5,
	0x47,
	0x88,
	0x01,
	0xc9,
	0x21,
	0xba,
	0x9a,
	0x03,
	0xbb,
	0x74,
	0x81,
	0x37,
	0xf0,
	0x18,
	0xa9,
	0x16,
	0x8f,
	0x00,
	0x6a,
	0x9c,
	0xd8,
	0x73,
	0x1d,
	0xb0,
	0xb7,
	0xcb,
	0xe0,
	0x3e,
	0x9c,
	0xaf,
	0xcd,
	0xf1,
	0xa7,
	0x14,
	0xd6,
	0x4e,
	0x00,
	0x86,
	0x47,
	0x91,
	0x9c,
	0xca,
	0x88,
	0x6f,
	0x61,
	0xf5,
	0xd8,
	0xff,
	0xfe,
	0x03,
	0x8f,
	0x00,
};

static bool append_bytes_checked(RzBuffer *b, const ut8 *data, ut64 len) {
	return rz_buf_append_bytes(b, data, len);
}

static void append_u16_le(RzBuffer *b, ut16 v) {
	ut8 tmp[2];
	rz_write_le16(tmp, v);
	(void)append_bytes_checked(b, tmp, 2);
}

static void append_u32_le(RzBuffer *b, ut32 v) {
	ut8 tmp[4];
	rz_write_le32(tmp, v);
	(void)append_bytes_checked(b, tmp, 4);
}

static void append_utf16_ascii(RzBuffer *b, const char *s) {
	for (size_t i = 0; s[i] != '\0'; i++) {
		append_u16_le(b, (ut8)s[i]);
	}
	append_u16_le(b, 0);
}

static void append_nsis_entry(RzBuffer *b, ut32 op, st32 p0, st32 p1, st32 p2, st32 p3, st32 p4, st32 p5) {
	append_u32_le(b, op);
	append_u32_le(b, (ut32)p0);
	append_u32_le(b, (ut32)p1);
	append_u32_le(b, (ut32)p2);
	append_u32_le(b, (ut32)p3);
	append_u32_le(b, (ut32)p4);
	append_u32_le(b, (ut32)p5);
}

static void write_first_header(RzBuffer *b, ut32 flags, ut32 hdr_len, ut32 arc_len) {
	static const ut8 sig[16] = {
		0xef, 0xbe, 0xad, 0xde, 'N', 'u', 'l', 'l', 's', 'o', 'f', 't', 'I', 'n', 's', 't'
	};
	append_u32_le(b, flags);
	(void)append_bytes_checked(b, sig, sizeof(sig));
	append_u32_le(b, hdr_len);
	append_u32_le(b, arc_len);
}

static bool test_bounded_decompression_helpers(void) {
	/* Raw deflate roundtrip, allow_partial prefix, and max_out rejection */
	const char *msg = "NSIS raw deflate test payload repeated NSIS raw deflate test payload repeated!";
	int msg_len = (int)strlen(msg);
	int comp_len = 0;
	ut8 *comp = rz_deflatew((const ut8 *)msg, msg_len, NULL, &comp_len, -15);
	mu_assert_notnull(comp, "rz_deflatew failed");
	mu_assert_true(comp_len > 0, "comp_len > 0");

	RzBuffer *src = rz_buf_new_with_bytes(comp, (ut64)comp_len);
	free(comp);
	mu_assert_notnull(src, "src buf");

	size_t out_len = 0;
	ut8 *dec = rz_inflatew_buf_bounded(src, 0, (ut64)comp_len, 256, false, -15, &out_len);
	mu_assert_notnull(dec, "full bounded raw inflate");
	mu_assert_eq(out_len, (size_t)msg_len, "full inflate len");
	mu_assert_memeq(dec, (const ut8 *)msg, (size_t)msg_len, "full inflate content");
	free(dec);

	/* Strict cap smaller than decompressed size must fail */
	dec = rz_inflatew_buf_bounded(src, 0, (ut64)comp_len, 10, false, -15, &out_len);
	mu_assert_null(dec, "strict max_out must reject oversized output");

	/* Partial cap smaller than decompressed size must return exact prefix */
	dec = rz_inflatew_buf_bounded(src, 0, (ut64)comp_len, 16, true, -15, &out_len);
	mu_assert_notnull(dec, "allow_partial prefix inflate");
	mu_assert_eq(out_len, (size_t)16, "partial prefix len");
	mu_assert_memeq(dec, (const ut8 *)msg, 16, "partial prefix bytes");
	free(dec);
	/* Exact boundary offset == buf_sz must fail cleanly without allocating decoder state */
	mu_assert_null(rz_inflatew_buf_bounded(src, (ut64)comp_len, 16, 64, false, -15, &out_len),
		"offset == buf_sz inflate rejected");
	rz_buf_free(src);

	/* Raw LZMA1 bad properties / huge dict rejection */
	RzBuffer *lz_src = rz_buf_new_with_bytes(nsis_solid_lzma_fixture + 33, sizeof(nsis_solid_lzma_fixture) - 33);
	ut8 bad_props[5] = { 230, 0x00, 0x00, 0x01, 0x00 };
	mu_assert_null(rz_lzma_raw_dec_buf_bounded(lz_src, 0, 100, bad_props, false, 1024, false, &out_len),
		"invalid lc/lp/pb props must fail");
	ut8 huge_dict[5] = { 0x5d, 0x00, 0x00, 0x00, 0x20 }; /* 512 MiB > 128 MiB cap */
	mu_assert_null(rz_lzma_raw_dec_buf_bounded(lz_src, 0, 100, huge_dict, false, 1024, false, &out_len),
		"oversized LZMA dict must fail");

	/* Valid partial LZMA1 prefix from solid fixture */
	ut8 good_props[5] = { 0x5d, 0x00, 0x00, 0x01, 0x00 };
	mu_assert_null(rz_lzma_raw_dec_buf_bounded(lz_src, rz_buf_size(lz_src), 16, good_props, false, 64, false, &out_len),
		"offset == buf_sz LZMA rejected");
	dec = rz_lzma_raw_dec_buf_bounded(lz_src, 0, rz_buf_size(lz_src), good_props, false, 4, true, &out_len);
	mu_assert_notnull(dec, "partial LZMA1 prefix decode");
	mu_assert_eq(out_len, (size_t)4, "partial LZMA1 prefix len");
	mu_assert_eq(rz_read_le32(dec), 0x19bU, "solid header_size prefix matches FirstHeader");
	free(dec);

	/* Solid LZMA stream without EOS marker succeeds when allow_partial == true */
	dec = rz_lzma_raw_dec_buf_bounded(lz_src, 0, rz_buf_size(lz_src) - 4, good_props, false, 4096, true, &out_len);
	mu_assert_notnull(dec, "solid LZMA without EOS succeeds with allow_partial");
	mu_assert_true(out_len >= 4, "decoded bytes without EOS");
	free(dec);
	rz_buf_free(lz_src);

	mu_end;
}

static bool test_nsis_non_solid_lzma_bcj_and_unreferenced(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	const RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nsis", NULL);
	mu_assert_notnull(xtr, "xtr.nsis plugin registered");

	RzBuffer *buf = rz_buf_new_with_bytes(nsis_lzma_bcj_fixture, sizeof(nsis_lzma_bcj_fixture));
	mu_assert_notnull(buf, "fixture buffer");
	mu_assert_true(xtr->check_buffer(buf), "check_buffer matches LZMA+BCJ NSIS");

	RzList *list = xtr->extractall_from_buffer(bin, buf);
	mu_assert_notnull(list, "extractall_from_buffer");
	mu_assert_eq(rz_list_length(list), 4, "2 referenced + 1 unreferenced + [NSIS].nsi");

	RzBinXtrData *d0 = rz_list_get_n(list, 0);
	mu_assert_notnull(d0, "entry 0");
	mu_assert_streq(d0->metadata->libname, "sub_hello.txt", "entry 0 sanitized path");
	mu_assert_streq(d0->metadata->type, "lzma+bcj", "codec metadata in type");
	mu_assert_null(d0->metadata->machine, "non-PE entry has NULL machine");
	mu_assert_eq(d0->offset, (ut64)0, "decompressed xtr entry offset == 0");
	mu_assert_eq(d0->size, (ut64)strlen("Hello from NSIS LZMA+BCJ!"), "entry 0 size");
	ut8 out0[32] = { 0 };
	mu_assert_eq(rz_buf_read_at(d0->buf, 0, out0, d0->size), (st64)d0->size, "read entry 0");
	mu_assert_memeq(out0, (const ut8 *)"Hello from NSIS LZMA+BCJ!", d0->size, "entry 0 content");

	RzBinXtrData *d1 = rz_list_get_n(list, 1);
	mu_assert_notnull(d1, "entry 1");
	mu_assert_streq(d1->metadata->libname, "sub_mod.dll", "entry 1 sanitized path");
	mu_assert_streq(d1->metadata->arch, "x86", "PE32 arch probed");
	mu_assert_streq(d1->metadata->machine, "i386", "PE32 machine probed");
	mu_assert_eq(d1->metadata->bits, 32, "PE32 bits probed");
	mu_assert_eq(d1->offset, (ut64)0, "decompressed PE entry offset == 0");
	ut8 mz[2] = { 0 };
	mu_assert_eq(rz_buf_read_at(d1->buf, 0, mz, 2), 2, "read PE MZ");
	mu_assert_memeq(mz, (const ut8 *)"MZ", 2, "PE32 magic intact after BCJ");

	RzBinXtrData *d2 = rz_list_get_n(list, 2);
	mu_assert_notnull(d2, "entry 2 (unreferenced)");
	mu_assert_true(rz_str_startswith(d2->metadata->libname, "unreferenced_0_"), "unreferenced name prefix");
	mu_assert_eq(d2->size, (ut64)strlen("HIDDEN_STAGE_BLOB"), "unreferenced size");
	ut8 out2[32] = { 0 };
	mu_assert_eq(rz_buf_read_at(d2->buf, 0, out2, d2->size), (st64)d2->size, "read unreferenced");
	mu_assert_memeq(out2, (const ut8 *)"HIDDEN_STAGE_BLOB", d2->size, "unreferenced content");

	/* Single-entry extract_from_buffer */
	RzBinXtrData *one = xtr->extract_from_buffer(bin, buf, 1);
	mu_assert_notnull(one, "extract_from_buffer(1)");
	mu_assert_streq(one->metadata->libname, "sub_mod.dll", "single extract name");
	rz_bin_xtrdata_free(one);
	mu_assert_null(xtr->extract_from_buffer(bin, buf, 99), "OOB index returns NULL");

	rz_list_free(list);
	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_end;
}

static bool test_nsis_solid_lzma(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	const RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nsis", NULL);
	mu_assert_notnull(xtr, "xtr.nsis plugin");

	RzBuffer *buf = rz_buf_new_with_bytes(nsis_solid_lzma_fixture, sizeof(nsis_solid_lzma_fixture));
	mu_assert_true(xtr->check_buffer(buf), "check_buffer matches solid LZMA NSIS");

	RzList *list = xtr->extractall_from_buffer(bin, buf);
	mu_assert_notnull(list, "solid extractall");
	mu_assert_eq(rz_list_length(list), 3, "2 solid entries + [NSIS].nsi");

	RzBinXtrData *d0 = rz_list_get_n(list, 0);
	mu_assert_streq(d0->metadata->libname, "sub_hello.txt", "solid entry 0 name");
	ut8 out0[32] = { 0 };
	mu_assert_eq(rz_buf_read_at(d0->buf, 0, out0, d0->size), (st64)d0->size, "read solid 0");
	mu_assert_memeq(out0, (const ut8 *)"Hello from NSIS LZMA+BCJ!", d0->size, "solid entry 0 bytes");

	RzBinXtrData *d1 = rz_list_get_n(list, 1);
	mu_assert_streq(d1->metadata->libname, "sub_mod.dll", "solid entry 1 name");
	mu_assert_streq(d1->metadata->arch, "x86", "solid PE32 arch");
	mu_assert_eq(d1->metadata->bits, 32, "solid PE32 bits");

	rz_list_free(list);
	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_end;
}

static RzBuffer *build_pe_zlib_unicode_uninst_sample(void) {
	/* Construct a minimal PE32 stub with NON-512-byte-aligned raw section end (0x213) */
	ut8 stub[0x213];
	memset(stub, 0, sizeof(stub));
	stub[0] = 'M';
	stub[1] = 'Z';
	rz_write_le32(stub + 0x3c, 0x40);
	memcpy(stub + 0x40, "PE\0\0", 4);
	rz_write_le16(stub + 0x44, 0x014c); /* i386 */
	rz_write_le16(stub + 0x46, 1); /* NumberOfSections */
	rz_write_le16(stub + 0x54, 0x60); /* SizeOfOptionalHeader */
	/* Section header at 0x40 + 24 + 0x60 = 0xb8 */
	memcpy(stub + 0xb8, ".text\0\0\0", 8);
	rz_write_le32(stub + 0xb8 + 16, 0x113); /* SizeOfRawData */
	rz_write_le32(stub + 0xb8 + 20, 0x100); /* PointerToRawData -> end = 0x213 */
	memcpy(stub + 0x100, "STUBORIG", 8);

	/* Build nested uninstaller NSIS stored archive */
	RzBuffer *un_hdr = rz_buf_new_empty(0);
	ut8 u_prefix[0x12c] = { 0 };
	(void)append_bytes_checked(un_hdr, u_prefix, sizeof(u_prefix));
	ut32 u_ent_off = (ut32)rz_buf_size(un_hdr);
	append_nsis_entry(un_hdr, 1, 0, 0, 0, 0, 0, 0); /* EW_RET */
	ut32 u_str_off = (ut32)rz_buf_size(un_hdr);
	append_u16_le(un_hdr, 0);
	append_utf16_ascii(un_hdr, "Uninstall");
	ut32 u_hdr_len = (ut32)rz_buf_size(un_hdr);
	ut8 tmp8[8];
	rz_write_le32(tmp8, u_ent_off);
	rz_write_le32(tmp8 + 4, 1);
	rz_buf_write_at(un_hdr, 4 + 2 * 8, tmp8, 8);
	rz_write_le32(tmp8, u_str_off);
	rz_write_le32(tmp8 + 4, 0);
	rz_buf_write_at(un_hdr, 4 + 3 * 8, tmp8, 8);

	RzBuffer *un_arc = rz_buf_new_empty(0);
	write_first_header(un_arc, 5 /* UNINSTALL | NO_CRC */, u_hdr_len, 28 + 4 + u_hdr_len);
	append_u32_le(un_arc, u_hdr_len); /* stored header */
	ut64 uh_sz = 0;
	const ut8 *uh_ptr = rz_buf_data(un_hdr, &uh_sz);
	(void)append_bytes_checked(un_arc, uh_ptr, uh_sz);
	rz_buf_free(un_hdr);

	/* Icon patch changing "STUBORIG" at 0x100 -> "UNINSTOK" */
	RzBuffer *patch = rz_buf_new_empty(0);
	append_u32_le(patch, 8);
	append_u32_le(patch, 0x100);
	(void)append_bytes_checked(patch, (const ut8 *)"UNINSTOK", 8);
	append_u32_le(patch, 0);

	/* Outer payloads */
	const char *p_body = "unicode-zlib-payload";
	int p_comp_len = 0;
	ut8 *p_comp = rz_deflatew((const ut8 *)p_body, (int)strlen(p_body), NULL, &p_comp_len, -15);
	ut64 patch_sz = 0;
	const ut8 *patch_ptr = rz_buf_data(patch, &patch_sz);
	int patch_comp_len = 0;
	ut8 *patch_comp = rz_deflatew(patch_ptr, (int)patch_sz, NULL, &patch_comp_len, -15);

	ut32 off_payload = 0;
	ut32 off_patch = 4 + (ut32)p_comp_len;

	/* Outer CommonHeader (NSIS-3 Unicode with LangTable, $PLUGINSDIR, and path traversal entry) */
	RzBuffer *sblk = rz_buf_new_empty(0);
	append_u16_le(sblk, 0); /* char 0 = "" */
	ut32 s_pf = (ut32)(rz_buf_size(sblk) / 2);
	append_utf16_ascii(sblk, "ProgramFilesDir");
	ut32 s_file = (ut32)(rz_buf_size(sblk) / 2);
	/* $PLUGINSDIR\..\..\evil:test.bin -> tests VAR decoding + traversal sanitization */
	append_u16_le(sblk, 3); /* NSIS3_CODE_VAR */
	append_u16_le(sblk, 0x809a); /* var 26 = $PLUGINSDIR */
	append_utf16_ascii(sblk, "\\..\\..\\evil:test.bin");
	ut32 s_rel = (ut32)(rz_buf_size(sblk) / 2);
	append_utf16_ascii(sblk, "rel.dat");
	ut32 s_uninst = (ut32)(rz_buf_size(sblk) / 2);
	append_utf16_ascii(sblk, "Uninstall.exe");
	ut32 s_uninst_alt = (ut32)(rz_buf_size(sblk) / 2);
	append_u16_le(sblk, 3); /* NSIS3_CODE_VAR */
	append_u16_le(sblk, 0x8095); /* var 21 = $INSTDIR */
	append_utf16_ascii(sblk, "\\Uninstall.exe");
	ut32 s_lang_en = (ut32)(rz_buf_size(sblk) / 2);
	append_utf16_ascii(sblk, "EnglishDir");
	(void)s_pf;

	RzBuffer *hdr = rz_buf_new_empty(0);
	ut8 prefix[0x12c] = { 0 };
	rz_write_le32(prefix + 0x64, 14); /* langtable_size = 10 + 4 */
	(void)append_bytes_checked(hdr, prefix, sizeof(prefix));
	ut32 ent_off = (ut32)rz_buf_size(hdr);
	append_nsis_entry(hdr, 11, -1, 1, 0, 0, 0, 0); /* SetOutPath $(LSTR_0) = "EnglishDir" */
	append_nsis_entry(hdr, 20, 0, (st32)s_file, (st32)off_payload, 0, 0, 0); /* File (rooted $PLUGINSDIR) */
	append_nsis_entry(hdr, 20, 0, (st32)s_rel, (st32)off_payload, 0, 0, 0); /* File (relative -> EnglishDir\rel.dat) */
	append_nsis_entry(hdr, 62, (st32)s_uninst, (st32)off_patch, (st32)patch_sz, (st32)s_uninst_alt, 0, 0); /* WriteUninstaller */
	ut32 str_off = (ut32)rz_buf_size(hdr);
	ut64 sb_sz = 0;
	const ut8 *sb_ptr = rz_buf_data(sblk, &sb_sz);
	(void)append_bytes_checked(hdr, sb_ptr, sb_sz);
	ut32 lt_off = (ut32)rz_buf_size(hdr);
	/* LangTable[0]: id=1033 (en-US), dlg=0, rtl=0, LSTR_0=s_lang_en */
	append_u16_le(hdr, 1033);
	append_u32_le(hdr, 0);
	append_u32_le(hdr, 0);
	append_u32_le(hdr, s_lang_en);
	ut32 hdr_len = (ut32)rz_buf_size(hdr);
	rz_write_le32(tmp8, ent_off);
	rz_write_le32(tmp8 + 4, 4);
	rz_buf_write_at(hdr, 4 + 2 * 8, tmp8, 8);
	rz_write_le32(tmp8, str_off);
	rz_write_le32(tmp8 + 4, 0);
	rz_buf_write_at(hdr, 4 + 3 * 8, tmp8, 8);
	rz_write_le32(tmp8, lt_off);
	rz_write_le32(tmp8 + 4, 1);
	rz_buf_write_at(hdr, 4 + 4 * 8, tmp8, 8);
	/* NB_DATA offset points into post-header datablock (> hdr_len) and must be accepted */
	rz_write_le32(tmp8, hdr_len + 0x1000U);
	rz_write_le32(tmp8 + 4, 1);
	rz_buf_write_at(hdr, 4 + 7 * 8, tmp8, 8);

	ut64 hdr_sz = 0;
	const ut8 *hdr_ptr = rz_buf_data(hdr, &hdr_sz);
	int hdr_comp_len = 0;
	ut8 *hdr_comp = rz_deflatew(hdr_ptr, (int)hdr_sz, NULL, &hdr_comp_len, -15);

	ut64 ua_sz = 0;
	const ut8 *ua_ptr = rz_buf_data(un_arc, &ua_sz);
	ut32 arc_len = 28 + 4 + (ut32)hdr_comp_len + 4 + (ut32)p_comp_len + 4 + (ut32)patch_comp_len + 4 + (ut32)ua_sz;

	RzBuffer *out = rz_buf_new_empty(0);
	(void)append_bytes_checked(out, stub, sizeof(stub));
	write_first_header(out, 4 /* NO_CRC */, hdr_len, arc_len);
	append_u32_le(out, 0x80000000U | (ut32)hdr_comp_len);
	(void)append_bytes_checked(out, hdr_comp, (ut64)hdr_comp_len);
	append_u32_le(out, 0x80000000U | (ut32)p_comp_len);
	(void)append_bytes_checked(out, p_comp, (ut64)p_comp_len);
	append_u32_le(out, 0x80000000U | (ut32)patch_comp_len);
	(void)append_bytes_checked(out, patch_comp, (ut64)patch_comp_len);
	append_u32_le(out, (ut32)ua_sz); /* uncompressed uninstaller archive */
	(void)append_bytes_checked(out, ua_ptr, ua_sz);

	free(p_comp);
	free(patch_comp);
	free(hdr_comp);
	rz_buf_free(patch);
	rz_buf_free(un_arc);
	rz_buf_free(sblk);
	rz_buf_free(hdr);
	return out;
}

static bool test_nsis_pe_unaligned_zlib_unicode_uninstaller(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	const RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nsis", NULL);
	mu_assert_notnull(xtr, "xtr.nsis plugin");

	RzBuffer *buf = build_pe_zlib_unicode_uninst_sample();
	mu_assert_notnull(buf, "build sample");
	mu_assert_true(xtr->check_buffer(buf), "detects non-512-aligned PE overlay NSIS");

	RzList *list = xtr->extractall_from_buffer(bin, buf);
	mu_assert_notnull(list, "extractall");
	mu_assert_eq(rz_list_length(list), 4, "rooted payload + LangString SetOutPath payload + reconstructed Uninstall.exe + [NSIS].nsi");

	RzBinXtrData *d0 = rz_list_get_n(list, 0);
	mu_assert_streq(d0->metadata->libname, "_PLUGINSDIR_evil_test.bin", "sanitized traversal and special chars");
	mu_assert_streq(d0->metadata->type, "zlib", "zlib codec in type");
	ut8 out0[32] = { 0 };
	mu_assert_eq(rz_buf_read_at(d0->buf, 0, out0, d0->size), (st64)d0->size, "read zlib payload");
	mu_assert_memeq(out0, (const ut8 *)"unicode-zlib-payload", d0->size, "zlib payload bytes");

	RzBinXtrData *d1 = rz_list_get_n(list, 1);
	mu_assert_streq(d1->metadata->libname, "EnglishDir_rel.dat", "LangString SetOutPath applied to relative File");

	RzBinXtrData *d2 = rz_list_get_n(list, 2);
	mu_assert_streq(d2->metadata->libname, "Uninstall.exe", "WriteUninstaller ignores SetOutPath");
	mu_assert_streq(d2->metadata->arch, "x86", "reconstructed Uninstall.exe PE32 arch");
	mu_assert_streq(d2->metadata->machine, "i386", "reconstructed Uninstall.exe PE32 machine");
	mu_assert_eq(d2->metadata->bits, 32, "reconstructed Uninstall.exe PE32 bits");
	mu_assert_eq(d2->offset, (ut64)0, "reconstructed Uninstall.exe offset == 0");
	ut8 patched[8] = { 0 };
	mu_assert_eq(rz_buf_read_at(d2->buf, 0x100, patched, 8), 8, "read patched stub bytes");
	mu_assert_memeq(patched, (const ut8 *)"UNINSTOK", 8, "uninstaller icon patch applied");
	/* Reconstructed Uninstall.exe must itself be recognized recursively by xtr.nsis */
	mu_assert_true(xtr->check_buffer(d2->buf), "reconstructed Uninstall.exe is valid nested NSIS");

	/* Loading Uninstall.exe via rz_bin_file_set_xtr_data_as_current_obj preserves non-zero obj_size & boffset==0 */
	RzBin *lbin = rz_bin_new();
	lbin->use_xtr = true;
	RzBinOptions lopt;
	rz_bin_options_init(&lopt, 0, 0, 0, false);
	lopt.filename = "pe_nsis.exe";
	RzBinFile *lbf = rz_bin_open_buf(lbin, buf, &lopt);
	mu_assert_notnull(lbf, "open pe_nsis with use_xtr");
	RzBinXtrData *lx = rz_list_get_n(lbf->xtr_data, 2);
	mu_assert_notnull(lx, "Uninstall.exe xtr_data present");
	mu_assert_true(rz_bin_file_set_xtr_data_as_current_obj(lbin, lbf, &lopt.obj_opts, lx), "set xtr data as current obj");
	mu_assert_notnull(lbf->o, "current object created");
	mu_assert_eq(lbf->o->obj_size, lx->size, "obj_size matches extracted buffer size");
	mu_assert_eq(lbf->o->boffset, (ut64)0, "boffset == 0 for standalone extracted buffer");
	rz_bin_free(lbin);

	rz_list_free(list);
	rz_buf_free(buf);
	rz_bin_free(bin);
	mu_end;
}

static bool test_nsis_solid_zlib_and_park_unicode(void) {
	/* Build a solid zlib Park Unicode archive */
	RzBuffer *sblk = rz_buf_new_empty(0);
	append_u16_le(sblk, 0);
	ut32 s_name = (ut32)(rz_buf_size(sblk) / 2);
	append_u16_le(sblk, 0xe001); /* PARK_CODE_VAR */
	append_u16_le(sblk, 0x801a); /* var 26 = $PLUGINSDIR (low 15 bits) */
	append_utf16_ascii(sblk, "\\park.dat");

	RzBuffer *hdr = rz_buf_new_empty(0);
	ut8 prefix[0x12c] = { 0 };
	(void)append_bytes_checked(hdr, prefix, sizeof(prefix));
	ut32 ent_off = (ut32)rz_buf_size(hdr);
	append_nsis_entry(hdr, 20, 0, (st32)s_name, 0, 0, 0, 0);
	ut32 str_off = (ut32)rz_buf_size(hdr);
	ut64 sb_sz = 0;
	const ut8 *sb_ptr = rz_buf_data(sblk, &sb_sz);
	(void)append_bytes_checked(hdr, sb_ptr, sb_sz);
	ut32 hdr_len = (ut32)rz_buf_size(hdr);
	ut8 tmp8[8];
	rz_write_le32(tmp8, ent_off);
	rz_write_le32(tmp8 + 4, 1);
	rz_buf_write_at(hdr, 4 + 2 * 8, tmp8, 8);
	rz_write_le32(tmp8, str_off);
	rz_write_le32(tmp8 + 4, 0);
	rz_buf_write_at(hdr, 4 + 3 * 8, tmp8, 8);

	const char *payload = "park-solid-zlib-data";
	RzBuffer *solid_plain = rz_buf_new_empty(0);
	append_u32_le(solid_plain, hdr_len);
	ut64 h_sz = 0;
	const ut8 *h_ptr = rz_buf_data(hdr, &h_sz);
	(void)append_bytes_checked(solid_plain, h_ptr, h_sz);
	append_u32_le(solid_plain, (ut32)strlen(payload));
	(void)append_bytes_checked(solid_plain, (const ut8 *)payload, strlen(payload));

	ut64 sp_sz = 0;
	const ut8 *sp_ptr = rz_buf_data(solid_plain, &sp_sz);
	int comp_len = 0;
	ut8 *comp = rz_deflatew(sp_ptr, (int)sp_sz, NULL, &comp_len, -15);
	mu_assert_notnull(comp, "deflate solid stream");

	RzBuffer *arc = rz_buf_new_empty(0);
	write_first_header(arc, 4, hdr_len, 28 + (ut32)comp_len);
	(void)append_bytes_checked(arc, comp, (ut64)comp_len);
	free(comp);
	rz_buf_free(solid_plain);
	rz_buf_free(hdr);
	rz_buf_free(sblk);

	RzBin *bin = rz_bin_new();
	const RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nsis", NULL);
	mu_assert_true(xtr->check_buffer(arc), "check_buffer matches solid zlib Park Unicode");

	RzList *list = xtr->extractall_from_buffer(bin, arc);
	mu_assert_notnull(list, "solid zlib extractall");
	mu_assert_eq(rz_list_length(list), 2, "1 solid zlib entry + [NSIS].nsi");
	RzBinXtrData *d0 = rz_list_get_n(list, 0);
	mu_assert_streq(d0->metadata->libname, "_PLUGINSDIR_park.dat", "Park Unicode var decoded");
	ut8 out[32] = { 0 };
	mu_assert_eq(rz_buf_read_at(d0->buf, 0, out, d0->size), (st64)d0->size, "read solid zlib payload");
	mu_assert_memeq(out, (const ut8 *)payload, strlen(payload), "solid zlib bytes");

	rz_list_free(list);
	rz_buf_free(arc);
	rz_bin_free(bin);
	mu_end;
}

static bool test_nsis_negative_and_malformed(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	const RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nsis", NULL);
	mu_assert_notnull(xtr, "xtr.nsis plugin");

	/* Empty buffer */
	RzBuffer *empty = rz_buf_new_empty(0);
	mu_assert_false(xtr->check_buffer(empty), "empty buffer rejected");
	mu_assert_null(xtr->extractall_from_buffer(bin, empty), "empty extractall NULL");
	rz_buf_free(empty);

	/* Decoy NullsoftInst signature with garbage payload must not match */
	ut8 decoy[1024];
	memset(decoy, 0x41, sizeof(decoy));
	rz_write_le32(decoy + 512, 4);
	static const ut8 sig[16] = {
		0xef, 0xbe, 0xad, 0xde, 'N', 'u', 'l', 'l', 's', 'o', 'f', 't', 'I', 'n', 's', 't'
	};
	memcpy(decoy + 516, sig, 16);
	rz_write_le32(decoy + 532, 0x100);
	rz_write_le32(decoy + 536, 400);
	RzBuffer *decoy_buf = rz_buf_new_with_bytes(decoy, sizeof(decoy));
	mu_assert_false(xtr->check_buffer(decoy_buf), "decoy magic with corrupt stream rejected");
	mu_assert_null(xtr->extractall_from_buffer(bin, decoy_buf), "decoy extractall NULL");
	rz_buf_free(decoy_buf);

	/* Stored CommonHeader with OOB entries offset must be rejected */
	RzBuffer *bad_hdr = rz_buf_new_empty(0);
	write_first_header(bad_hdr, 4, 68, 28 + 4 + 68);
	append_u32_le(bad_hdr, 68); /* stored len == hdr_len */
	ut8 bogus[68] = { 0 };
	rz_write_le32(bogus + 4 + 2 * 8, 60); /* entries off */
	rz_write_le32(bogus + 4 + 2 * 8 + 4, 100); /* 100 * 28 > 68 -> OOB */
	(void)append_bytes_checked(bad_hdr, bogus, sizeof(bogus));
	mu_assert_false(xtr->check_buffer(bad_hdr), "OOB CommonHeader blocks rejected");
	rz_buf_free(bad_hdr);

	/* Plain PE without NSIS overlay must not match */
	ut8 plain_pe[512];
	memset(plain_pe, 0, sizeof(plain_pe));
	plain_pe[0] = 'M';
	plain_pe[1] = 'Z';
	rz_write_le32(plain_pe + 0x3c, 0x40);
	memcpy(plain_pe + 0x40, "PE\0\0", 4);
	RzBuffer *pe_buf = rz_buf_new_with_bytes(plain_pe, sizeof(plain_pe));
	mu_assert_false(xtr->check_buffer(pe_buf), "plain PE rejected");
	rz_buf_free(pe_buf);

	rz_bin_free(bin);
	mu_end;
}

static bool test_nsis_stored_lifecycle_and_shell_folders(void) {
	/* Stored non-solid NSIS-3 ANSI archive placed at 512-byte offset exercising shell folders & load/size/destroy */
	RzBuffer *sblk = rz_buf_new_empty(0);
	ut8 nul = 0;
	(void)append_bytes_checked(sblk, &nul, 1);
	ut32 off_pf = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"ProgramFilesDir", 16);
	ut32 off_cf = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"CommonFilesDir", 15);
	ut32 off_name1 = (ut32)rz_buf_size(sblk);
	/* NSIS-3 ANSI: SHELL($PROGRAMFILES) + "\\" + SKIP('a') + "pp.bin" */
	ut8 tok1[] = { 2, (ut8)(0x80U | off_pf), 1, '\\', 4, 'a', 'p', 'p', '.', 'b', 'i', 'n', 0 };
	(void)append_bytes_checked(sblk, tok1, sizeof(tok1));
	ut32 off_name2 = (ut32)rz_buf_size(sblk);
	/* NSIS-3 ANSI: SHELL($SYSDIR = 37 = 0x25) + "\\helper.dll" */
	ut8 tok2[] = { 2, 0x25, 0x25, '\\', 'h', 'e', 'l', 'p', 'e', 'r', '.', 'd', 'l', 'l', 0 };
	(void)append_bytes_checked(sblk, tok2, sizeof(tok2));
	ut32 off_name3 = (ut32)rz_buf_size(sblk);
	/* NSIS-3 ANSI: SHELL($COMMONFILES64) + "\\c.bin" */
	ut8 tok3[] = { 2, (ut8)(0xc0U | off_cf), 1, '\\', 'c', '.', 'b', 'i', 'n', 0 };
	(void)append_bytes_checked(sblk, tok3, sizeof(tok3));

	RzBuffer *hdr = rz_buf_new_empty(0);
	ut8 prefix[0x12c] = { 0 };
	(void)append_bytes_checked(hdr, prefix, sizeof(prefix));
	ut32 ent_off = (ut32)rz_buf_size(hdr);
	append_nsis_entry(hdr, 20, 0, (st32)off_name1, 0, 0, 0, 0);
	append_nsis_entry(hdr, 20, 0, (st32)off_name2, 8, 0, 0, 0);
	append_nsis_entry(hdr, 20, 0, (st32)off_name3, 16, 0, 0, 0);
	ut32 str_off = (ut32)rz_buf_size(hdr);
	ut64 sb_sz = 0;
	const ut8 *sb_ptr = rz_buf_data(sblk, &sb_sz);
	(void)append_bytes_checked(hdr, sb_ptr, sb_sz);
	ut32 hdr_len = (ut32)rz_buf_size(hdr);
	ut8 tmp8[8];
	rz_write_le32(tmp8, ent_off);
	rz_write_le32(tmp8 + 4, 3);
	rz_buf_write_at(hdr, 4 + 2 * 8, tmp8, 8);
	rz_write_le32(tmp8, str_off);
	rz_write_le32(tmp8 + 4, 0);
	rz_buf_write_at(hdr, 4 + 3 * 8, tmp8, 8);

	RzBuffer *arc = rz_buf_new_empty(0);
	ut8 pad[512] = { 0 };
	(void)append_bytes_checked(arc, pad, sizeof(pad));
	ut32 arc_len = 28 + 4 + hdr_len + 3 * 8;
	write_first_header(arc, 4, hdr_len, arc_len);
	append_u32_le(arc, hdr_len);
	ut64 h_sz = 0;
	const ut8 *h_ptr = rz_buf_data(hdr, &h_sz);
	(void)append_bytes_checked(arc, h_ptr, h_sz);
	append_u32_le(arc, 4);
	(void)append_bytes_checked(arc, (const ut8 *)"AAA1", 4);
	append_u32_le(arc, 4);
	(void)append_bytes_checked(arc, (const ut8 *)"BBB2", 4);
	append_u32_le(arc, 4);
	(void)append_bytes_checked(arc, (const ut8 *)"CCC3", 4);

	rz_buf_free(hdr);
	rz_buf_free(sblk);

	RzBin *bin = rz_bin_new();
	bin->use_xtr = false;
	const RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nsis", NULL);
	mu_assert_notnull(xtr, "xtr.nsis");
	mu_assert_true(xtr->check_buffer(arc), "512-aligned stored NSIS detected");

	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "stored_nsis.bin";
	RzBinFile *bf = rz_bin_open_buf(bin, arc, &opt);
	mu_assert_notnull(bf, "rz_bin_open_buf opens stored buffer");
	mu_assert_true(xtr->load(bin), "xtr->load succeeds");
	mu_assert_eq(xtr->size(bin), 4, "xtr->size == 4 (3 files + [NSIS].nsi)");
	/* Reloading must free prior xtr_obj cleanly */
	mu_assert_true(xtr->load(bin), "xtr->load reload succeeds");
	xtr->destroy(bin);

	/* Also verify rz_bin_open_buf with use_xtr = true dispatches to xtr.nsis */
	RzBin *xbin = rz_bin_new();
	xbin->use_xtr = true;
	RzBinFile *xbf = rz_bin_open_buf(xbin, arc, &opt);
	mu_assert_notnull(xbf, "rz_bin_open_buf with use_xtr opens via xtr.nsis");
	mu_assert_notnull(xbf->xtr_data, "xtr_data populated");
	mu_assert_eq(rz_list_length(xbf->xtr_data), 4, "4 xtr_data entries");
	rz_bin_free(xbin);

	RzList *list = xtr->extractall_from_buffer(bin, arc);
	mu_assert_notnull(list, "stored extractall");
	mu_assert_eq(rz_list_length(list), 4, "3 stored entries + [NSIS].nsi");
	RzBinXtrData *d0 = rz_list_get_n(list, 0);
	RzBinXtrData *d1 = rz_list_get_n(list, 1);
	RzBinXtrData *d2 = rz_list_get_n(list, 2);
	mu_assert_streq(d0->metadata->libname, "_PROGRAMFILES_app.bin", "PROGRAMFILES shell + skip decoded");
	mu_assert_streq(d0->metadata->type, "stored", "stored codec metadata in type");
	mu_assert_streq(d1->metadata->libname, "_SYSDIR_helper.dll", "SYSDIR shell decoded");
	mu_assert_streq(d2->metadata->libname, "_COMMONFILES64_c.bin", "COMMONFILES64 shell decoded");

	rz_list_free(list);
	rz_buf_free(arc);
	rz_bin_free(bin);
	mu_end;
}

/* Non-solid plain LZMA (dict=1024 clamped to 4096, trailing CRC) with x64/arm32/arm64 PEs + duplicate + ".." name */
static const ut8 nsis_plain_lzma_multi_arch_fixture[236] = {
	0x00,
	0x00,
	0x00,
	0x00,
	0xef,
	0xbe,
	0xad,
	0xde,
	0x4e,
	0x75,
	0x6c,
	0x6c,
	0x73,
	0x6f,
	0x66,
	0x74,
	0x49,
	0x6e,
	0x73,
	0x74,
	0xe4,
	0x01,
	0x00,
	0x00,
	0xec,
	0x00,
	0x00,
	0x00,
	0x4f,
	0x00,
	0x00,
	0x80,
	0x5d,
	0x00,
	0x04,
	0x00,
	0x00,
	0x00,
	0x00,
	0x6e,
	0x00,
	0x73,
	0xf8,
	0x10,
	0x15,
	0x18,
	0xee,
	0x59,
	0x91,
	0x07,
	0x47,
	0xe4,
	0x81,
	0xa4,
	0x5f,
	0xff,
	0x6f,
	0x76,
	0xde,
	0x18,
	0xeb,
	0x5a,
	0x51,
	0x9a,
	0x8c,
	0xd5,
	0x91,
	0xc9,
	0x91,
	0xe5,
	0x8f,
	0xb6,
	0x9f,
	0x26,
	0xbd,
	0x61,
	0xa7,
	0x6e,
	0x92,
	0xa2,
	0x15,
	0xed,
	0xbd,
	0x08,
	0x1e,
	0x4f,
	0x6d,
	0x77,
	0xde,
	0x01,
	0x4b,
	0x47,
	0x31,
	0x7e,
	0x7c,
	0xfe,
	0x62,
	0xb3,
	0x6c,
	0x1a,
	0xd6,
	0xae,
	0x2d,
	0xe7,
	0x3d,
	0xed,
	0xff,
	0xe8,
	0xae,
	0x20,
	0x00,
	0x1d,
	0x00,
	0x00,
	0x80,
	0x5d,
	0x00,
	0x04,
	0x00,
	0x00,
	0x00,
	0x26,
	0x96,
	0x7c,
	0x1b,
	0x8c,
	0xab,
	0x3e,
	0x03,
	0x7b,
	0xbd,
	0xa5,
	0x11,
	0xba,
	0x81,
	0x79,
	0x60,
	0x87,
	0x2a,
	0xff,
	0xec,
	0x63,
	0x00,
	0x00,
	0x1d,
	0x00,
	0x00,
	0x80,
	0x5d,
	0x00,
	0x04,
	0x00,
	0x00,
	0x00,
	0x26,
	0x96,
	0x7c,
	0x1b,
	0x8c,
	0xab,
	0x3e,
	0x03,
	0x7b,
	0xbd,
	0xa5,
	0x43,
	0xfd,
	0x1c,
	0xae,
	0x48,
	0xa5,
	0x3c,
	0xff,
	0xee,
	0xa5,
	0x00,
	0x00,
	0x1d,
	0x00,
	0x00,
	0x80,
	0x5d,
	0x00,
	0x04,
	0x00,
	0x00,
	0x00,
	0x26,
	0x96,
	0x7c,
	0x1b,
	0x8c,
	0xab,
	0x3e,
	0x03,
	0x7b,
	0xbd,
	0xa5,
	0x11,
	0xc4,
	0xe4,
	0x25,
	0x60,
	0x87,
	0x2a,
	0xff,
	0xec,
	0x63,
	0x00,
	0x00,
	0x12,
	0x00,
	0x00,
	0x80,
	0x5d,
	0x00,
	0x04,
	0x00,
	0x00,
	0x00,
	0x22,
	0x13,
	0xc6,
	0xda,
	0x93,
	0x9b,
	0xff,
	0xff,
	0xf7,
	0x80,
	0x40,
	0x00,
	0x11,
	0x22,
	0x33,
	0x44,
};

/* Solid LZMA+BCJ with 1 referenced and 1 unreferenced block */
static const ut8 nsis_solid_lzma_bcj_fixture[85] = {
	0x04,
	0x00,
	0x00,
	0x00,
	0xef,
	0xbe,
	0xad,
	0xde,
	0x4e,
	0x75,
	0x6c,
	0x6c,
	0x73,
	0x6f,
	0x66,
	0x74,
	0x49,
	0x6e,
	0x73,
	0x74,
	0x4f,
	0x01,
	0x00,
	0x00,
	0x55,
	0x00,
	0x00,
	0x00,
	0x01,
	0x5d,
	0x00,
	0x00,
	0x01,
	0x00,
	0x00,
	0x27,
	0x80,
	0x3c,
	0x1b,
	0x7a,
	0xaa,
	0xbe,
	0x5b,
	0x7b,
	0x7b,
	0x5a,
	0x7d,
	0x00,
	0x7d,
	0x98,
	0xd9,
	0xae,
	0x2a,
	0x32,
	0x23,
	0x0d,
	0x73,
	0xb4,
	0x2b,
	0xf3,
	0xb5,
	0x9c,
	0x97,
	0xa6,
	0x15,
	0x40,
	0xad,
	0x5b,
	0x44,
	0xdc,
	0x08,
	0xb0,
	0xb4,
	0xfc,
	0x90,
	0xfc,
	0xd7,
	0x01,
	0x27,
	0x1f,
	0xff,
	0x32,
	0x0e,
	0xc0,
	0x00,
};

static bool test_nsis_extended_codecs_and_layouts(void) {
	/* Multi-chunk raw deflate (> 20 KiB) + valid 0-byte deflate + truncated deflate/LZMA */
	size_t big_sz = 24576;
	ut8 *big = malloc(big_sz);
	mu_assert_notnull(big, "alloc big");
	for (size_t i = 0; i < big_sz; i++) {
		big[i] = (ut8)((i * 31 + (i >> 5)) & 0xff);
	}
	int big_clen = 0;
	ut8 *big_comp = rz_deflatew(big, (int)big_sz, NULL, &big_clen, -15);
	mu_assert_notnull(big_comp, "deflate 24 KiB");
	RzBuffer *bsrc = rz_buf_new_with_bytes(big_comp, (ut64)big_clen);
	size_t out_len = 0;
	ut8 *big_dec = rz_inflatew_buf_bounded(bsrc, 0, (ut64)big_clen, big_sz + 64, false, -15, &out_len);
	mu_assert_notnull(big_dec, "inflate 24 KiB bounded");
	mu_assert_eq(out_len, big_sz, "24 KiB len");
	mu_assert_memeq(big_dec, big, big_sz, "24 KiB bytes");
	free(big_dec);
	/* Truncated deflate stream must fail when allow_partial=false */
	mu_assert_null(rz_inflatew_buf_bounded(bsrc, 0, (ut64)(big_clen / 2), big_sz, false, -15, &out_len),
		"truncated deflate rejected");
	/* Out-of-bounds offset or zero src_len must fail */
	mu_assert_null(rz_inflatew_buf_bounded(bsrc, (ut64)big_clen + 1, 10, 64, false, -15, &out_len), "OOB inflate offset");
	mu_assert_null(rz_inflatew_buf_bounded(bsrc, 0, 0, 64, false, -15, &out_len), "zero src_len inflate");
	rz_buf_free(bsrc);
	free(big_comp);
	free(big);

	/* Valid 0-byte raw deflate stream (0x03 0x00) */
	static const ut8 empty_deflate[2] = { 0x03, 0x00 };
	RzBuffer *esrc = rz_buf_new_with_bytes(empty_deflate, sizeof(empty_deflate));
	ut8 *edec = rz_inflatew_buf_bounded(esrc, 0, sizeof(empty_deflate), 64, false, -15, &out_len);
	mu_assert_notnull(edec, "valid 0-byte raw deflate returns non-NULL");
	mu_assert_eq(out_len, (size_t)0, "0-byte raw deflate length");
	free(edec);
	rz_buf_free(esrc);

	/* Non-solid plain LZMA with dict<4096 clamp, trailing CRC, PE64/ARM32/ARM64, dup dedup, ".." fallback */
	RzBin *bin = rz_bin_new();
	const RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nsis", NULL);
	mu_assert_notnull(xtr, "xtr.nsis");
	mu_assert_eq(xtr->size(bin), 0, "unloaded xtr->size == 0");

	RzBuffer *lz_buf = rz_buf_new_with_bytes(nsis_plain_lzma_multi_arch_fixture, sizeof(nsis_plain_lzma_multi_arch_fixture));
	mu_assert_true(xtr->check_buffer(lz_buf), "plain LZMA multi-arch check_buffer");
	RzList *list = xtr->extractall_from_buffer(bin, lz_buf);
	mu_assert_notnull(list, "plain LZMA extractall");
	mu_assert_eq(rz_list_length(list), 5, "duplicate deduplicated -> 4 files + [NSIS].nsi");

	RzBinXtrData *d0 = rz_list_get_n(list, 0);
	RzBinXtrData *d1 = rz_list_get_n(list, 1);
	RzBinXtrData *d2 = rz_list_get_n(list, 2);
	RzBinXtrData *d3 = rz_list_get_n(list, 3);
	mu_assert_streq(d0->metadata->libname, "_0__R2__VAR_2_x64.dll", "vars $0/$R2/$VAR_2 decoded");
	mu_assert_streq(d0->metadata->arch, "x86", "PE64 arch");
	mu_assert_streq(d0->metadata->machine, "AMD 64", "PE64 machine");
	mu_assert_eq(d0->metadata->bits, 64, "PE64 bits");
	mu_assert_streq(d0->metadata->type, "lzma", "plain lzma codec in type");
	mu_assert_streq(d1->metadata->arch, "arm", "PE ARM32 arch");
	mu_assert_eq(d1->metadata->bits, 32, "PE ARM32 bits");
	mu_assert_streq(d2->metadata->arch, "arm", "PE ARM64 arch");
	mu_assert_streq(d2->metadata->machine, "ARM64", "PE ARM64 machine");
	mu_assert_eq(d2->metadata->bits, 64, "PE ARM64 bits");
	mu_assert_streq(d3->metadata->libname, "unnamed", "dot-only name sanitized to unnamed");
	rz_list_free(list);
	rz_buf_free(lz_buf);

	/* Solid LZMA+BCJ with referenced + unreferenced block */
	RzBuffer *sbcj = rz_buf_new_with_bytes(nsis_solid_lzma_bcj_fixture, sizeof(nsis_solid_lzma_bcj_fixture));
	mu_assert_true(xtr->check_buffer(sbcj), "solid LZMA+BCJ check_buffer");
	RzList *slist = xtr->extractall_from_buffer(bin, sbcj);
	mu_assert_notnull(slist, "solid LZMA+BCJ extractall");
	mu_assert_eq(rz_list_length(slist), 3, "1 referenced + 1 unreferenced + [NSIS].nsi");
	RzBinXtrData *s0 = rz_list_get_n(slist, 0);
	RzBinXtrData *s1 = rz_list_get_n(slist, 1);
	mu_assert_streq(s0->metadata->libname, "a.bin", "solid ref entry");
	mu_assert_true(rz_str_startswith(s1->metadata->libname, "unreferenced_0_"), "solid unref entry");
	ut8 ubuf[8] = { 0 };
	mu_assert_eq(rz_buf_read_at(s1->buf, 0, ubuf, 6), 6, "read solid unref");
	mu_assert_memeq(ubuf, (const ut8 *)"UNREF2", 6, "solid unref bytes");
	rz_list_free(slist);
	rz_buf_free(sbcj);

	/* Truncated raw LZMA1 stream rejection */
	RzBuffer *tlz = rz_buf_new_with_bytes(nsis_solid_lzma_bcj_fixture + 34, 10);
	ut8 props64[5] = { 0x5d, 0x00, 0x00, 0x01, 0x00 };
	mu_assert_null(rz_lzma_raw_dec_buf_bounded(tlz, 0, 10, props64, true, 4096, false, &out_len),
		"truncated LZMA+BCJ stream rejected");
	rz_buf_free(tlz);

	rz_bin_free(bin);
	mu_end;
}

static char *slurp_xtr_script(RzList /*<RzBinXtrData *>*/ *list) {
	RzListIter *it;
	RzBinXtrData *d;
	rz_list_foreach (list, it, d) {
		if (d && d->metadata && RZ_STR_EQ(d->metadata->libname, "[NSIS].nsi")) {
			char *s = calloc(d->size + 1, 1);
			if (!s) {
				return NULL;
			}
			if (d->size > 0 && rz_buf_read_at(d->buf, 0, (ut8 *)s, d->size) != (st64)d->size) {
				free(s);
				return NULL;
			}
			return s;
		}
	}
	return NULL;
}

static bool test_nsis_64bit_unpatched_uninstaller_and_edge_cases(void) {
	/* 1. 64-bit NSIS CommonHeader (12-byte block headers) + overlong filename cap + RTF/CP1252 dialect safety */
	RzBuffer *sblk = rz_buf_new_empty(0);
	ut8 nul = 0;
	(void)append_bytes_checked(sblk, &nul, 1);
	/* RTF license marker (0x02 "{\\rtf1") + CP1252 high bytes (0xfc..0xff) must not confuse ANSI dialect */
	const ut8 rtf_lic[] = { 0x02, '{', '\\', 'r', 't', 'f', '1', 0xfc, 0xfd, 0xfe, 0xff, 0 };
	(void)append_bytes_checked(sblk, rtf_lic, sizeof(rtf_lic));
	ut32 s_dir64 = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"C:\\App64", 9);
	ut32 s_long = (ut32)rz_buf_size(sblk);
	ut8 long_name[240];
	memset(long_name, 'A', sizeof(long_name) - 1);
	long_name[sizeof(long_name) - 1] = '\0';
	(void)append_bytes_checked(sblk, long_name, sizeof(long_name));

	RzBuffer *hdr64 = rz_buf_new_empty(0);
	ut8 prefix64[0x14c] = { 0 }; /* 4 + 8*12 + 0xe8 = 0x14c */
	for (size_t c = 0; c < 10; c++) {
		rz_write_le32(prefix64 + 0x8c + c * 4, 0xffffffffU);
	}
	rz_write_le32(prefix64 + 0x8c, 0); /* 64-bit .onInit = 0 */
	rz_write_le32(prefix64 + 0x138, s_dir64); /* 64-bit InstallDir */
	(void)append_bytes_checked(hdr64, prefix64, sizeof(prefix64));
	ut32 ent64_off = (ut32)rz_buf_size(hdr64);
	append_nsis_entry(hdr64, 20, 0, (st32)s_long, 0, 0, 0, 0);
	ut32 str64_off = (ut32)rz_buf_size(hdr64);
	ut64 sb64_sz = 0;
	const ut8 *sb64_ptr = rz_buf_data(sblk, &sb64_sz);
	(void)append_bytes_checked(hdr64, sb64_ptr, sb64_sz);
	ut32 hdr64_len = (ut32)rz_buf_size(hdr64);
	/* Write 12-byte 64-bit block headers: offset_lo, offset_hi=0, num */
	ut8 bho12[12] = { 0 };
	rz_write_le32(bho12, ent64_off);
	rz_write_le32(bho12 + 8, 1);
	rz_buf_write_at(hdr64, 4 + 2 * 12, bho12, 12);
	rz_write_le32(bho12, str64_off);
	rz_write_le32(bho12 + 8, 0);
	rz_buf_write_at(hdr64, 4 + 3 * 12, bho12, 12);

	RzBuffer *arc64 = rz_buf_new_empty(0);
	write_first_header(arc64, 4, hdr64_len, 28 + 4 + hdr64_len + 8);
	append_u32_le(arc64, hdr64_len);
	ut64 h64_sz = 0;
	const ut8 *h64_ptr = rz_buf_data(hdr64, &h64_sz);
	(void)append_bytes_checked(arc64, h64_ptr, h64_sz);
	append_u32_le(arc64, 4);
	(void)append_bytes_checked(arc64, (const ut8 *)"64OK", 4);
	rz_buf_free(hdr64);
	rz_buf_free(sblk);

	RzBin *bin = rz_bin_new();
	const RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nsis", NULL);
	mu_assert_notnull(xtr, "xtr.nsis");
	mu_assert_true(xtr->check_buffer(arc64), "64-bit NSIS CommonHeader detected");
	RzList *l64 = xtr->extractall_from_buffer(bin, arc64);
	mu_assert_notnull(l64, "64-bit NSIS extractall");
	mu_assert_eq(rz_list_length(l64), 2, "64-bit NSIS 1 entry + [NSIS].nsi");
	RzBinXtrData *x64 = rz_list_get_n(l64, 0);
	mu_assert_eq(strlen(x64->metadata->libname), (size_t)180, "overlong libname capped at 180 chars");
	ut8 buf4[4] = { 0 };
	mu_assert_eq(rz_buf_read_at(x64->buf, 0, buf4, 4), 4, "read 64-bit entry");
	mu_assert_memeq(buf4, (const ut8 *)"64OK", 4, "64-bit entry bytes");
	char *s64 = slurp_xtr_script(l64);
	mu_assert_notnull(s64, "64-bit [NSIS].nsi emitted");
	mu_assert_notnull(strstr(s64, "Dialect: NSIS-2 ANSI 64-bit"), "64-bit dialect header");
	mu_assert_notnull(strstr(s64, "InstallDir \"C:\\App64\""), "64-bit InstallDir offset");
	mu_assert_notnull(strstr(s64, "Function .onInit"), "64-bit callback offset");
	free(s64);
	rz_list_free(l64);
	rz_buf_free(arc64);

	/* 2. NSIS 3.08+ unpatched uninstaller (icon_sz == 0) */
	ut8 stub[0x100] = { 0 };
	stub[0] = 'M';
	stub[1] = 'Z';
	rz_write_le32(stub + 0x3c, 0x40);
	memcpy(stub + 0x40, "PE\0\0", 4);
	rz_write_le16(stub + 0x44, 0x014c);
	rz_write_le16(stub + 0x46, 1);
	rz_write_le16(stub + 0x54, 0x60);
	rz_write_le32(stub + 0xb8 + 16, 0x20);
	rz_write_le32(stub + 0xb8 + 20, 0xe0);

	RzBuffer *usblk = rz_buf_new_empty(0);
	(void)append_bytes_checked(usblk, &nul, 1);
	ut32 u_name = (ut32)rz_buf_size(usblk);
	(void)append_bytes_checked(usblk, (const ut8 *)"UninstNoPatch.exe", 18);

	RzBuffer *uhdr = rz_buf_new_empty(0);
	ut8 uprefix[0x12c] = { 0 };
	(void)append_bytes_checked(uhdr, uprefix, sizeof(uprefix));
	ut32 uent = (ut32)rz_buf_size(uhdr);
	/* EW_WRITEUNINSTALLER with icon_sz (p2) == 0 -> p1 points directly to uninstaller payload */
	append_nsis_entry(uhdr, 62, (st32)u_name, 0, 0, 0, 0, 0);
	ut32 ustr = (ut32)rz_buf_size(uhdr);
	ut64 usb_sz = 0;
	const ut8 *usb_ptr = rz_buf_data(usblk, &usb_sz);
	(void)append_bytes_checked(uhdr, usb_ptr, usb_sz);
	ut32 uhdr_len = (ut32)rz_buf_size(uhdr);
	ut8 tmp8[8];
	rz_write_le32(tmp8, uent);
	rz_write_le32(tmp8 + 4, 1);
	rz_buf_write_at(uhdr, 4 + 2 * 8, tmp8, 8);
	rz_write_le32(tmp8, ustr);
	rz_write_le32(tmp8 + 4, 0);
	rz_buf_write_at(uhdr, 4 + 3 * 8, tmp8, 8);

	const char *nested_tag = "UNINST_RAW_BODY";
	ut32 nlen = (ut32)strlen(nested_tag);
	RzBuffer *uarc = rz_buf_new_empty(0);
	(void)append_bytes_checked(uarc, stub, sizeof(stub));
	write_first_header(uarc, 4, uhdr_len, 28 + 4 + uhdr_len + 4 + nlen);
	append_u32_le(uarc, uhdr_len);
	ut64 uh_sz = 0;
	const ut8 *uh_ptr = rz_buf_data(uhdr, &uh_sz);
	(void)append_bytes_checked(uarc, uh_ptr, uh_sz);
	append_u32_le(uarc, nlen);
	(void)append_bytes_checked(uarc, (const ut8 *)nested_tag, nlen);
	rz_buf_free(uhdr);
	rz_buf_free(usblk);

	RzList *ul = xtr->extractall_from_buffer(bin, uarc);
	mu_assert_notnull(ul, "unpatched uninstaller extractall");
	mu_assert_eq(rz_list_length(ul), 2, "1 unpatched uninstaller entry + [NSIS].nsi");
	RzBinXtrData *ud = rz_list_get_n(ul, 0);
	mu_assert_streq(ud->metadata->libname, "UninstNoPatch.exe", "unpatched uninstaller name");
	mu_assert_eq(ud->size, (ut64)(sizeof(stub) + nlen), "rebuilt stub + uninst size");
	ut8 tail[16] = { 0 };
	mu_assert_eq(rz_buf_read_at(ud->buf, sizeof(stub), tail, nlen), (st64)nlen, "read unpatched tail");
	mu_assert_memeq(tail, (const ut8 *)nested_tag, nlen, "unpatched uninstaller bytes intact");
	rz_list_free(ul);
	rz_buf_free(uarc);

	/* 3. NSIS_LAYOUT_LOG detection via parameter-count validation (raw op 64 with 5 params -> EW_SECTIONSET in LOG layout) */
	RzBuffer *lsblk = rz_buf_new_empty(0);
	(void)append_bytes_checked(lsblk, &nul, 1);
	ut32 l_name = (ut32)rz_buf_size(lsblk);
	(void)append_bytes_checked(lsblk, (const ut8 *)"logged.bin", 11);

	RzBuffer *lhdr = rz_buf_new_empty(0);
	ut8 lprefix[0x12c] = { 0 };
	(void)append_bytes_checked(lhdr, lprefix, sizeof(lprefix));
	ut32 lent = (ut32)rz_buf_size(lhdr);
	append_nsis_entry(lhdr, 20, 0, (st32)l_name, 0, 0, 0, 0); /* EW_EXTRACTFILE */
	append_nsis_entry(lhdr, 63, 0, (st32)l_name, 0, 0, 0, 0); /* raw 63 = EW_LOG (LogText) in LOG layout */
	append_nsis_entry(lhdr, 64, 1, 2, -1, 0, (st32)l_name, 0); /* raw 64 with 5 params -> valid in LOG (SECTIONSET) */
	append_nsis_entry(lhdr, 68, 0, 0, 0, 0, 0, 0); /* raw 68 = EW_LOCKWINDOW in LOG layout */
	ut32 lstr = (ut32)rz_buf_size(lhdr);
	ut64 lsb_sz = 0;
	const ut8 *lsb_ptr = rz_buf_data(lsblk, &lsb_sz);
	(void)append_bytes_checked(lhdr, lsb_ptr, lsb_sz);
	ut32 lhdr_len = (ut32)rz_buf_size(lhdr);
	rz_write_le32(tmp8, lent);
	rz_write_le32(tmp8 + 4, 4);
	rz_buf_write_at(lhdr, 4 + 2 * 8, tmp8, 8);
	rz_write_le32(tmp8, lstr);
	rz_write_le32(tmp8 + 4, 0);
	rz_buf_write_at(lhdr, 4 + 3 * 8, tmp8, 8);

	RzBuffer *larc = rz_buf_new_empty(0);
	write_first_header(larc, 4, lhdr_len, 28 + 4 + lhdr_len + 8);
	append_u32_le(larc, lhdr_len);
	ut64 lh_sz = 0;
	const ut8 *lh_ptr = rz_buf_data(lhdr, &lh_sz);
	(void)append_bytes_checked(larc, lh_ptr, lh_sz);
	append_u32_le(larc, 4);
	(void)append_bytes_checked(larc, (const ut8 *)"LOG!", 4);
	rz_buf_free(lhdr);
	rz_buf_free(lsblk);

	RzList *ll = xtr->extractall_from_buffer(bin, larc);
	mu_assert_notnull(ll, "LOG layout extractall");
	mu_assert_eq(rz_list_length(ll), 2, "LOG layout 1 entry + [NSIS].nsi");
	RzBinXtrData *ld = rz_list_get_n(ll, 0);
	mu_assert_streq(ld->metadata->libname, "logged.bin", "LOG layout entry name");
	char *slog = slurp_xtr_script(ll);
	mu_assert_notnull(slog, "LOG [NSIS].nsi emitted");
	mu_assert_notnull(strstr(slog, "Layout: log"), "LOG layout header");
	mu_assert_notnull(strstr(slog, "  LogText \"logged.bin\" ; [0001]"), "LOG LogText decoded");
	mu_assert_notnull(strstr(slog, "  SectionSetText \"logged.bin\" \"logged.bin\" ; [0002]"), "LOG SectionSetText decoded");
	mu_assert_notnull(strstr(slog, "  LockWindow on ; [0003]"), "LOG LockWindow decoded");
	free(slog);
	rz_list_free(ll);
	rz_buf_free(larc);

	/* 4. Park-3 Unicode without WriteUninstaller detected via parameter-count validation + EW_FINDPROC */
	RzBuffer *psblk = rz_buf_new_empty(0);
	append_u16_le(psblk, 0);
	ut32 p_name = (ut32)(rz_buf_size(psblk) / 2);
	append_u16_le(psblk, 0xe001); /* PARK_CODE_VAR */
	append_u16_le(psblk, 0x801a); /* $PLUGINSDIR */
	append_utf16_ascii(psblk, "\\park3.bin");

	RzBuffer *phdr = rz_buf_new_empty(0);
	ut8 pprefix[0x12c] = { 0 };
	(void)append_bytes_checked(phdr, pprefix, sizeof(pprefix));
	ut32 pent = (ut32)rz_buf_size(phdr);
	append_nsis_entry(phdr, 20, 0, (st32)p_name, 0, 0, 0, 0); /* EW_EXTRACTFILE */
	append_nsis_entry(phdr, 46, (st32)p_name, (st32)p_name, 0, 1, 1, 1); /* raw 46 = REGISTERDLL (6 params) in Park3 */
	append_nsis_entry(phdr, 73, 0, (st32)p_name, 0, 0, 0, 0); /* raw 73 = EW_FINDPROC in Park3 */
	ut32 pstr = (ut32)rz_buf_size(phdr);
	ut64 psb_sz = 0;
	const ut8 *psb_ptr = rz_buf_data(psblk, &psb_sz);
	(void)append_bytes_checked(phdr, psb_ptr, psb_sz);
	ut32 phdr_len = (ut32)rz_buf_size(phdr);
	rz_write_le32(tmp8, pent);
	rz_write_le32(tmp8 + 4, 3);
	rz_buf_write_at(phdr, 4 + 2 * 8, tmp8, 8);
	rz_write_le32(tmp8, pstr);
	rz_write_le32(tmp8 + 4, 0);
	rz_buf_write_at(phdr, 4 + 3 * 8, tmp8, 8);

	RzBuffer *parc = rz_buf_new_empty(0);
	write_first_header(parc, 4, phdr_len, 28 + 4 + phdr_len + 8);
	append_u32_le(parc, phdr_len);
	ut64 ph_sz = 0;
	const ut8 *ph_ptr = rz_buf_data(phdr, &ph_sz);
	(void)append_bytes_checked(parc, ph_ptr, ph_sz);
	append_u32_le(parc, 4);
	(void)append_bytes_checked(parc, (const ut8 *)"PK3!", 4);
	rz_buf_free(phdr);
	rz_buf_free(psblk);

	RzList *pl = xtr->extractall_from_buffer(bin, parc);
	mu_assert_notnull(pl, "Park3 without WriteUninstaller extractall");
	mu_assert_eq(rz_list_length(pl), 2, "Park3 1 entry + [NSIS].nsi");
	RzBinXtrData *pd = rz_list_get_n(pl, 0);
	mu_assert_streq(pd->metadata->libname, "_PLUGINSDIR_park3.bin", "Park3 entry name");
	char *sp3 = slurp_xtr_script(pl);
	mu_assert_notnull(sp3, "Park3 [NSIS].nsi emitted");
	mu_assert_notnull(strstr(sp3, "Layout: park3"), "Park3 layout without WriteUninstaller");
	mu_assert_notnull(strstr(sp3, "  FindProc $0 \"$PLUGINSDIR\\park3.bin\" ; [0002]"), "Park3 FindProc decoded");
	free(sp3);
	rz_list_free(pl);
	rz_buf_free(parc);

	rz_bin_free(bin);
	mu_end;
}

static bool test_nsis_script_decompiler_opcodes(void) {
	/* Stored ANSI archive exercising callbacks, Pages, SectionGroup + Section, InitPluginsDir, and all major opcodes */
	RzBuffer *sblk = rz_buf_new_empty(0);
	ut8 nul = 0;
	(void)append_bytes_checked(sblk, &nul, 1);
	ut32 s_dir = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"C:\\App", 7);
	ut32 s_key = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"Software\\Demo", 14);
	ut32 s_val = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"InstallPath", 12);
	ut32 s_sec = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"MainSection", 12);
	ut32 s_grp = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"GroupHdr", 9);
	ut32 s_esc = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"a\tb\nc\r\"$end", 12);
	ut32 s_dll = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"System.dll", 11);
	ut32 s_fn = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"Call", 5);
	ut32 s_unreg = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"DllUnregisterServer", 20);
	ut32 s_cmd = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"cmd.exe /c echo hi", 19);
	ut32 s_open = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"open", 5);
	ut32 s_ini = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"cfg.ini", 8);
	ut32 s_zero = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"0", 2);
	ut32 s_one = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"1", 2);
	ut32 s_two = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"2", 2);
	ut32 s_four = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"4", 2);
	ut32 s_six = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"6", 2);
	ut32 s_256 = (ut32)rz_buf_size(sblk);
	(void)append_bytes_checked(sblk, (const ut8 *)"256", 4);

	RzBuffer *hdr = rz_buf_new_empty(0);
	ut8 prefix[0x12c] = { 0 };
	rz_write_le32(prefix + 0x44, 0x80000002U); /* HKLM */
	rz_write_le32(prefix + 0x48, s_key);
	rz_write_le32(prefix + 0x4c, s_val);
	/* Callbacks: all -1 except .onInit = 0 */
	for (size_t c = 0; c < 10; c++) {
		rz_write_le32(prefix + 0x6c + c * 4, 0xffffffffU);
	}
	rz_write_le32(prefix + 0x6c, 0); /* .onInit = 0 */
	rz_write_le32(prefix + 0x118, s_dir); /* InstallDir */
	(void)append_bytes_checked(hdr, prefix, sizeof(prefix));

	/* Page[0] with prefunc = 2 */
	ut32 pg_off = (ut32)rz_buf_size(hdr);
	ut8 page[64];
	memset(page, 0xff, sizeof(page));
	rz_write_le32(page + 8, 2); /* prefunc = 2 */
	(void)append_bytes_checked(hdr, page, sizeof(page));

	/* Section[0]: SectionGroup at code = 0 (must NOT hijack Function .onInit) */
	ut32 sec_off = (ut32)rz_buf_size(hdr);
	ut8 sec_grp[1048] = { 0 };
	rz_write_le32(sec_grp + 0, s_grp);
	rz_write_le32(sec_grp + 8, 0x02); /* NSIS_SF_SECGRP */
	rz_write_le32(sec_grp + 12, 0); /* code = 0 */
	rz_write_le32(sec_grp + 16, 0); /* code_size = 0 */
	(void)append_bytes_checked(hdr, sec_grp, sizeof(sec_grp));

	/* Section[1] (ANSI 24 + 1024 = 1048 bytes) at code = 3, code_size patched after emitting section body */
	ut32 sec1_off = (ut32)rz_buf_size(hdr);
	ut8 sec[1048] = { 0 };
	rz_write_le32(sec + 0, s_sec);
	rz_write_le32(sec + 8, 1); /* NSIS_SF_SELECTED */
	rz_write_le32(sec + 12, 3); /* code = 3 */
	rz_write_le32(sec + 16, 0); /* patched below */
	(void)append_bytes_checked(hdr, sec, sizeof(sec));

	/* Entries */
	ut32 ent_off = (ut32)rz_buf_size(hdr);
	/* [0] .onInit: Call InitPluginsDir (patched below), Return */
	append_nsis_entry(hdr, 5, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(hdr, 1, 0, 0, 0, 0, 0, 0);
	/* [2] page_0_pre: Return */
	append_nsis_entry(hdr, 1, 0, 0, 0, 0, 0, 0);
	/* [3..] Section "MainSection" exercising broad opcode matrix */
	append_nsis_entry(hdr, 2, 0, 0, 0, 0, 0, 0); /* [3] Nop */
	append_nsis_entry(hdr, 2, 6, 0, 0, 0, 0, 0); /* [4] Goto label_5 */
	append_nsis_entry(hdr, 5, 6, 1, 0, 0, 0, 0); /* [5] Call :label_5 (p[1]==1 -> label, not function) */
	append_nsis_entry(hdr, 3, (st32)s_esc, 0, 0, 0, 0, 0); /* Abort escaped */
	append_nsis_entry(hdr, 4, 0, 0, 0, 0, 0, 0); /* Quit */
	append_nsis_entry(hdr, 6, (st32)s_esc, 0, 0, 0, 0, 0); /* DetailPrint */
	append_nsis_entry(hdr, 7, (st32)s_one, 0, 0, 0, 0, 0); /* Sleep */
	append_nsis_entry(hdr, 8, 0, 0, 0, 0, 0, 0); /* BringToFront */
	append_nsis_entry(hdr, 9, 1, 0, 0, 0, 0, 0); /* SetDetailsView */
	append_nsis_entry(hdr, 10, (st32)s_ini, 0x20, 0, 0, 0, 0); /* SetFileAttributes */
	append_nsis_entry(hdr, 11, (st32)s_dir, 1, 0, 0, 0, 0); /* SetOutPath */
	append_nsis_entry(hdr, 11, (st32)s_dir, 0, 0, 0, 0, 0); /* CreateDirectory */
	append_nsis_entry(hdr, 12, (st32)s_ini, 4, 0, 0, 0, 0); /* IfFileExists */
	append_nsis_entry(hdr, 13, 2, (st32)s_zero, 0, 0, 0, 0); /* ClearErrors ("0") */
	append_nsis_entry(hdr, 13, 2, 0, 0, 0, 0, 0); /* ClearErrors (NSIS 3.10 empty str) */
	append_nsis_entry(hdr, 13, 2, (st32)s_one, 0, 0, 0, 0); /* SetErrors */
	append_nsis_entry(hdr, 13, 4, (st32)s_one, 0, 0, 0, 0); /* SetRebootFlag true */
	append_nsis_entry(hdr, 13, 4, (st32)s_zero, 0, 0, 0, 0); /* SetRebootFlag false */
	append_nsis_entry(hdr, 13, 1, (st32)s_one, 0, 0, 0, 0); /* SetShellVarContext all */
	append_nsis_entry(hdr, 13, 0, (st32)s_one, 0, 0, 0, 0); /* SetAutoClose true */
	append_nsis_entry(hdr, 13, 8, (st32)s_one, 0, 0, 0, 0); /* SetSilent silent */
	append_nsis_entry(hdr, 13, 12, (st32)s_256, 0, 0, 0, 0); /* SetRegView 64 */
	append_nsis_entry(hdr, 13, 12, (st32)s_zero, 0, 0, 0, 0); /* SetRegView 32 */
	append_nsis_entry(hdr, 13, 13, 0, 1, 0, 0, 0); /* SetDetailsPrint lastused */
	append_nsis_entry(hdr, 13, 13, (st32)s_six, -1, 0, 0, 0); /* SetDetailsPrint none (NSIS 3.10 save-and-set p[2]==-1) */
	append_nsis_entry(hdr, 13, 13, (st32)s_zero, 0, 0, 0, 0); /* SetDetailsPrint both */
	append_nsis_entry(hdr, 13, 13, (st32)s_two, 0, 0, 0, 0); /* SetDetailsPrint textonly */
	append_nsis_entry(hdr, 13, 13, (st32)s_four, 0, 0, 0, 0); /* SetDetailsPrint listonly */
	append_nsis_entry(hdr, 13, 13, (st32)s_six, 0, 0, 0, 0); /* SetDetailsPrint none */
	append_nsis_entry(hdr, 13, 7, (st32)s_one, 0, 0, 0, 0); /* generic SetFlag */
	append_nsis_entry(hdr, 14, 4, 0, 2, 0, 0, 0); /* IfErrors */
	append_nsis_entry(hdr, 14, 0, 0, 3, 0, 0, 0); /* IfAbort */
	append_nsis_entry(hdr, 14, 0, 0, 4, 0, 0, 0); /* IfRebootFlag */
	append_nsis_entry(hdr, 14, 0, 0, 8, 0, 0, 0); /* IfSilent */
	append_nsis_entry(hdr, 15, 0, 11, 0, 0, 0, 0); /* GetErrorLevel */
	append_nsis_entry(hdr, 15, 1, 9, 0, 0, 0, 0); /* GetInstDirError */
	append_nsis_entry(hdr, 16, (st32)s_ini, (st32)s_dll, 1, 0, 0, 0); /* Rename /REBOOTOK */
	append_nsis_entry(hdr, 17, (st32)s_ini, 1, 0, 0, 0, 0); /* GetFullPathName /SHORT */
	append_nsis_entry(hdr, 18, 2, (st32)s_cmd, 0, 0, 0, 0); /* SearchPath */
	append_nsis_entry(hdr, 19, 3, (st32)s_dir, 0, 0, 0, 0); /* GetTempFileName */
	append_nsis_entry(hdr, 21, (st32)s_ini, 4, 0, 0, 0, 0); /* Delete /REBOOTOK (DEL_REBOOT=4) */
	append_nsis_entry(hdr, 21, (st32)s_ini, 0, 0, 0, 0, 0); /* Delete without /REBOOTOK */
	append_nsis_entry(hdr, 22, 0x50114, (st32)s_esc, 6, 4, 7, 5); /* MessageBox */
	append_nsis_entry(hdr, 23, (st32)s_dir, 1, 0, 0, 0, 0); /* plain RMDir (DEL_DIR=1, no /REBOOTOK) */
	append_nsis_entry(hdr, 23, (st32)s_dir, 7, 0, 0, 0, 0); /* RMDir /r /REBOOTOK (DEL_DIR|DEL_RECURSE|DEL_REBOOT) */
	append_nsis_entry(hdr, 24, 0, (st32)s_esc, 0, 0, 0, 0); /* StrLen */
	append_nsis_entry(hdr, 25, 0, (st32)s_esc, (st32)s_one, (st32)s_one, 0, 0); /* StrCpy */
	append_nsis_entry(hdr, 26, (st32)s_one, (st32)s_one, 4, 0, 1, 0); /* StrCmpS */
	append_nsis_entry(hdr, 27, 0, (st32)s_val, 1, 0, 0, 0); /* ReadEnvStr */
	append_nsis_entry(hdr, 28, (st32)s_one, (st32)s_one, 4, 0, 0, 1); /* IntCmpU */
	append_nsis_entry(hdr, 29, 0, (st32)s_one, (st32)s_one, 0, 0, 0); /* IntOp + */
	append_nsis_entry(hdr, 29, 1, (st32)s_one, 0, 7, 0, 0); /* IntOp ! (unary) */
	append_nsis_entry(hdr, 29, 2, (st32)s_one, (st32)s_two, 13, 0, 0); /* IntOp >>> (binary) */
	append_nsis_entry(hdr, 30, 0, (st32)s_esc, (st32)s_one, 0, 0, 0); /* IntFmt */
	append_nsis_entry(hdr, 31, (st32)s_one, 0, 0, 0, 0, 0); /* Push */
	append_nsis_entry(hdr, 31, 0, 1, 0, 0, 0, 0); /* Pop $0 */
	append_nsis_entry(hdr, 31, 0, 0, 2, 0, 0, 0); /* Exch 2 */
	append_nsis_entry(hdr, 32, 0, (st32)s_key, (st32)s_val, (st32)s_one, (st32)s_one, 0); /* FindWindow */
	append_nsis_entry(hdr, 33, 0, (st32)s_one, (st32)s_one, (st32)s_one, (st32)s_one, 0); /* SendMessage */
	append_nsis_entry(hdr, 34, (st32)s_one, 4, 0, 0, 0, 0); /* IsWindow */
	append_nsis_entry(hdr, 35, 0, (st32)s_one, (st32)s_one, 0, 0, 0); /* GetDlgItem */
	append_nsis_entry(hdr, 36, (st32)s_one, 0x10, 0, 0, 0, 0); /* SetCtlColors */
	append_nsis_entry(hdr, 37, (st32)s_ini, 1046, 1, 0, 0, 0); /* classic SetBrandingImage /IMGID /RESIZETOFIT */
	append_nsis_entry(hdr, 37, -1, (st32)s_ini, 1046, (st32)0xc0010000U, 0, 0); /* NSIS 3.05+ LoadAndSetImage /IMGID */
	append_nsis_entry(hdr, 37, 2, (st32)s_ini, (st32)s_one, (st32)0xc0010110U, 0, 0); /* NSIS 3.05+ LoadAndSetImage /HWND $2 */
	append_nsis_entry(hdr, 38, 0, (st32)s_val, (st32)s_one, (st32)s_one, 0, 0); /* CreateFont */
	append_nsis_entry(hdr, 39, (st32)s_one, (st32)s_one, 0, 0, 0, 0); /* ShowWindow */
	append_nsis_entry(hdr, 39, (st32)s_one, (st32)s_one, 0, 1, 0, 0); /* EnableWindow (p[3]!=0) */
	append_nsis_entry(hdr, 39, 0, 0, 1, 0, 0, 0); /* HideWindow (p[2]!=0) */
	append_nsis_entry(hdr, 40, (st32)s_open, (st32)s_cmd, (st32)s_one, 0, 0, 0); /* ExecShell */
	append_nsis_entry(hdr, 41, (st32)s_cmd, 0, 0, 0, 0, 0); /* Exec (p[2]==0, even with p[1]==0) */
	append_nsis_entry(hdr, 41, (st32)s_cmd, 0, 1, 0, 0, 0); /* ExecWait (p[2]!=0) */
	append_nsis_entry(hdr, 42, 0, 1, (st32)s_ini, 0, 0, 0); /* GetFileTime (p[2]=file, p[0..1]=vars) */
	append_nsis_entry(hdr, 43, 0, 1, (st32)s_dll, 0, 0, 0); /* GetDLLVersion */
	append_nsis_entry(hdr, 43, 2, 3, (st32)s_dll, 2, 0, 0); /* GetDLLVersion /ProductVersion */
	append_nsis_entry(hdr, 44, (st32)s_dll, (st32)s_fn, 0, 1, 0, 0); /* CallInstDLL /NOUNLOAD (p[2]==0, p[3]==1) */
	append_nsis_entry(hdr, 44, (st32)s_dll, 0, 1, 0, 0, 0); /* RegDLL (p[2]!=0) */
	append_nsis_entry(hdr, 44, (st32)s_dll, (st32)s_unreg, 1, 0, 0, 0); /* UnRegDLL */
	append_nsis_entry(hdr, 45, (st32)s_ini, (st32)s_cmd, (st32)s_one, 0, 0, 0); /* CreateShortCut */
	append_nsis_entry(hdr, 46, (st32)s_ini, (st32)s_dir, 0, 0, 0, 0); /* CopyFiles */
	append_nsis_entry(hdr, 47, 0x0badf00d, 0, 0, 0, 0, 0); /* Reboot */
	ut32 call_helper_off = (ut32)rz_buf_size(hdr);
	append_nsis_entry(hdr, 5, 0, 0, 0, 0, 0, 0); /* Call func_<helper> (patched below) */

	/* End MainSection cleanly here: NSIS code_size excludes the trailing Return at code + code_size */
	ut32 sec1_end_idx = (ut32)((rz_buf_size(hdr) - ent_off) / 28);
	ut8 sec1_csz[4];
	rz_write_le32(sec1_csz, sec1_end_idx - 3);
	rz_buf_write_at(hdr, sec1_off + 16, sec1_csz, 4);
	append_nsis_entry(hdr, 1, 0, 0, 0, 0, 0, 0); /* section's terminating Return -> closes SectionEnd right after */

	/* Canonical 14-instruction InitPluginsDir sequence */
	ut32 initp_idx = (ut32)((rz_buf_size(hdr) - ent_off) / 28);
	ut8 call_initp_p0[4];
	rz_write_le32(call_initp_p0, initp_idx + 1);
	rz_buf_write_at(hdr, ent_off + 4, call_initp_p0, 4);
	append_nsis_entry(hdr, 13, 13, 0, 0, 0, 0, 0);
	append_nsis_entry(hdr, 26, (st32)s_one, 0, 0, (st32)(initp_idx + 12), 0, 0);
	append_nsis_entry(hdr, 31, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(hdr, 13, 2, (st32)s_zero, 0, 0, 0, 0);
	append_nsis_entry(hdr, 19, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(hdr, 21, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(hdr, 11, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(hdr, 14, (st32)(initp_idx + 13), 0, 2, 0, 0, 0);
	append_nsis_entry(hdr, 25, 26, 0, 0, 0, 0, 0);
	append_nsis_entry(hdr, 31, 0, 1, 0, 0, 0, 0);
	append_nsis_entry(hdr, 1, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(hdr, 22, 0, (st32)s_esc, 0, 0, 0, 0);
	append_nsis_entry(hdr, 4, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(hdr, 1, 0, 0, 0, 0, 0, 0);

	/* Remaining opcodes in called helper func_<helper_idx>: INI, Reg, File I/O, Find*, SectionSet, InstType, LockWindow, FPUTWS/FGETWS, unknown */
	ut32 helper_idx = (ut32)((rz_buf_size(hdr) - ent_off) / 28);
	ut8 call_helper_p0[4];
	rz_write_le32(call_helper_p0, helper_idx + 1);
	rz_buf_write_at(hdr, call_helper_off + 4, call_helper_p0, 4);
	append_nsis_entry(hdr, 48, 0, 0, 0, (st32)s_ini, 0, 0); /* FlushINI */
	append_nsis_entry(hdr, 48, (st32)s_sec, 0, 0, (st32)s_ini, 0, 0); /* DeleteINISec */
	append_nsis_entry(hdr, 48, (st32)s_sec, (st32)s_val, 0, (st32)s_ini, 0, 0); /* DeleteINIStr */
	append_nsis_entry(hdr, 48, (st32)s_sec, (st32)s_val, (st32)s_one, (st32)s_ini, 1, 0); /* WriteINIStr (p[4]!=0) */
	append_nsis_entry(hdr, 48, (st32)s_sec, (st32)s_val, 0, (st32)s_ini, 1, 0); /* WriteINIStr empty value */
	append_nsis_entry(hdr, 49, 0, (st32)s_sec, (st32)s_val, (st32)s_ini, 0, 0); /* ReadINIStr */
	append_nsis_entry(hdr, 50, 0, (st32)0x80000001U, (st32)s_key, (st32)s_val, 0, 0); /* DeleteRegValue HKCU */
	append_nsis_entry(hdr, 50, 0, (st32)0x80000001U, (st32)s_key, 0, 0, 0); /* DeleteRegValue default value */
	append_nsis_entry(hdr, 50, 0, (st32)0x80000002U, (st32)s_key, 0, 2, 0); /* DeleteRegKey /ifempty HKLM */
	append_nsis_entry(hdr, 51, (st32)0x80000002U, (st32)s_key, (st32)s_val, (st32)s_one, 4, 0); /* WriteRegDWORD HKLM */
	append_nsis_entry(hdr, 51, (st32)0x80000000U, (st32)s_key, (st32)s_val, (st32)s_one, 1, 2); /* WriteRegExpandStr HKCR (p4=1,p5=2) */
	append_nsis_entry(hdr, 51, (st32)0x80000003U, (st32)s_key, (st32)s_val, 0x42, 3, 0); /* WriteRegBin HKU (datablock_offset) */
	append_nsis_entry(hdr, 51, (st32)0x80000003U, (st32)s_key, (st32)s_val, 0x84, 3, 7); /* WriteRegMultiStr HKU */
	append_nsis_entry(hdr, 52, 0, (st32)0x80000002U, (st32)s_key, (st32)s_val, 0, 0); /* ReadRegStr */
	append_nsis_entry(hdr, 53, 0, (st32)0x80000002U, (st32)s_key, (st32)s_one, 1, 0); /* EnumRegKey */
	append_nsis_entry(hdr, 55, 0, (st32)0x80000000U, 3, (st32)s_ini, 0, 0); /* FileOpen r */
	append_nsis_entry(hdr, 55, 1, 0x40000000, 2, (st32)s_ini, 0, 0); /* FileOpen w */
	append_nsis_entry(hdr, 55, 2, (st32)0xc0000000U, 4, (st32)s_ini, 0, 0); /* FileOpen a */
	append_nsis_entry(hdr, 56, 0, (st32)s_esc, 0, 0, 0, 0); /* FileWrite */
	append_nsis_entry(hdr, 57, 0, 1, (st32)s_four, 0, 0, 0); /* FileRead */
	append_nsis_entry(hdr, 58, 0, 1, (st32)s_one, 0, 0, 0); /* FileSeek SET */
	append_nsis_entry(hdr, 58, 0, -1, (st32)s_one, 1, 0, 0); /* FileSeek CUR */
	append_nsis_entry(hdr, 58, 0, -1, (st32)s_zero, 2, 0, 0); /* FileSeek END */
	append_nsis_entry(hdr, 54, 0, 0, 0, 0, 0, 0); /* FileClose */
	append_nsis_entry(hdr, 61, 0, 1, (st32)s_ini, 0, 0, 0); /* FindFirst */
	append_nsis_entry(hdr, 60, 0, 1, 0, 0, 0, 0); /* FindNext */
	append_nsis_entry(hdr, 59, 0, 0, 0, 0, 0, 0); /* FindClose */
	append_nsis_entry(hdr, 63, (st32)s_zero, 0, 2, 0, 0, 0); /* SectionGetFlags */
	append_nsis_entry(hdr, 63, (st32)s_zero, 0, -1, 0, (st32)s_sec, 0); /* SectionSetText (text in p[4]) */
	append_nsis_entry(hdr, 64, 0, 1, 2, 0, 0, 0); /* InstTypeOp */
	append_nsis_entry(hdr, 67, 0, 0, 0, 0, 0, 0); /* LockWindow on */
	append_nsis_entry(hdr, 67, 1, 0, 0, 0, 0, 0); /* LockWindow off */
	append_nsis_entry(hdr, 68, 0, (st32)s_esc, 0, 0, 0, 0); /* FileWriteUTF16LE */
	append_nsis_entry(hdr, 69, 0, 1, (st32)s_four, 0, 0, 0); /* FileReadUTF16LE */
	append_nsis_entry(hdr, 99, 1, 2, 3, 4, 5, 6); /* unknown custom opcode */

	ut32 num_ent = (ut32)((rz_buf_size(hdr) - ent_off) / 28);
	ut32 str_off = (ut32)rz_buf_size(hdr);
	ut64 sb_sz = 0;
	const ut8 *sb_ptr = rz_buf_data(sblk, &sb_sz);
	(void)append_bytes_checked(hdr, sb_ptr, sb_sz);
	ut32 hdr_len = (ut32)rz_buf_size(hdr);

	ut8 tmp8[8];
	rz_write_le32(tmp8, pg_off);
	rz_write_le32(tmp8 + 4, 1);
	rz_buf_write_at(hdr, 4 + 0 * 8, tmp8, 8);
	rz_write_le32(tmp8, sec_off);
	rz_write_le32(tmp8 + 4, 2); /* SectionGroup + MainSection */
	rz_buf_write_at(hdr, 4 + 1 * 8, tmp8, 8);
	rz_write_le32(tmp8, ent_off);
	rz_write_le32(tmp8 + 4, num_ent);
	rz_buf_write_at(hdr, 4 + 2 * 8, tmp8, 8);
	rz_write_le32(tmp8, str_off);
	rz_write_le32(tmp8 + 4, 0);
	rz_buf_write_at(hdr, 4 + 3 * 8, tmp8, 8);

	RzBuffer *arc = rz_buf_new_empty(0);
	write_first_header(arc, 4, hdr_len, 28 + 4 + hdr_len);
	append_u32_le(arc, hdr_len);
	ut64 h_sz = 0;
	const ut8 *h_ptr = rz_buf_data(hdr, &h_sz);
	(void)append_bytes_checked(arc, h_ptr, h_sz);
	rz_buf_free(hdr);
	rz_buf_free(sblk);

	RzBin *bin = rz_bin_new();
	const RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nsis", NULL);
	RzList *list = xtr->extractall_from_buffer(bin, arc);
	mu_assert_notnull(list, "script-only archive extractall");
	char *script = slurp_xtr_script(list);
	mu_assert_notnull(script, "[NSIS].nsi emitted");

	/* Directives, boundaries, and uncommented syntax */
	mu_assert_notnull(strstr(script, "InstallDir \"C:\\App\""), "InstallDir emitted");
	mu_assert_notnull(strstr(script, "InstallDirRegKey HKLM \"Software\\Demo\" \"InstallPath\""), "InstallDirRegKey emitted");
	mu_assert_notnull(strstr(script, "Function .onInit\n"), ".onInit not hijacked by SectionGroup");
	mu_assert_null(strstr(script, "Section \"GroupHdr\""), "SectionGroup skipped");
	mu_assert_notnull(strstr(script, "  InitPluginsDir ; [0000] Call func_"), "InitPluginsDir recognized at call site");
	mu_assert_notnull(strstr(script, "Function page_0_pre\n"), "page_0_pre named");
	mu_assert_notnull(strstr(script, "Section \"MainSection\""), "Section named");
	mu_assert_notnull(strstr(script, "  Call :label_5 ; [0005]"), "Call :label_5 emitted without leading semicolon");
	mu_assert_null(strstr(script, "Function func_5"), "Call :label_5 did not create Function boundary");
	mu_assert_notnull(strstr(script, "  Return ; ["), "section Return emitted before SectionEnd");
	mu_assert_notnull(strstr(script, "  Call func_"), "regular helper Call emitted");
	mu_assert_notnull(strstr(script, "Function func_"), "regular helper Function boundary emitted");
	mu_assert_notnull(strstr(script, "SectionEnd\n\nFunction InitPluginsDir"), "SectionEnd closes after section Return before InitPluginsDir");
	mu_assert_notnull(strstr(script, "  SetBrandingImage /IMGID=1046 /RESIZETOFIT \"cfg.ini\" ; ["), "classic SetBrandingImage");
	mu_assert_notnull(strstr(script, "  LoadAndSetImage /IMGID=1046 \"cfg.ini\" ; ["), "NSIS 3.05+ LoadAndSetImage /IMGID");
	mu_assert_notnull(strstr(script, "  LoadAndSetImage /HWND \"1\" \"cfg.ini\" $2 ; ["), "NSIS 3.05+ LoadAndSetImage /HWND");

	/* Fixed P1/P2 opcodes */
	mu_assert_notnull(strstr(script, "  Abort \"a$\\tb$\\nc$\\r$\\\"$$end\" ; ["), "script string escaping");
	mu_assert_notnull(strstr(script, "  ClearErrors ; ["), "ClearErrors via string \"0\"");
	mu_assert_notnull(strstr(script, "  SetErrors ; ["), "SetErrors via string \"1\"");
	mu_assert_notnull(strstr(script, "  SetRebootFlag true ; ["), "SetRebootFlag true");
	mu_assert_notnull(strstr(script, "  SetRebootFlag false ; ["), "SetRebootFlag false");
	mu_assert_notnull(strstr(script, "  SetShellVarContext all ; ["), "SetShellVarContext all");
	mu_assert_notnull(strstr(script, "  SetAutoClose true ; ["), "SetAutoClose true");
	mu_assert_notnull(strstr(script, "  SetSilent silent ; ["), "SetSilent silent");
	mu_assert_notnull(strstr(script, "  SetRegView 64 ; ["), "SetRegView 64 via \"256\"");
	mu_assert_notnull(strstr(script, "  SetRegView 32 ; ["), "SetRegView 32 via \"0\"");
	mu_assert_notnull(strstr(script, "  SetDetailsPrint lastused ; ["), "SetDetailsPrint lastused");
	mu_assert_notnull(strstr(script, "  SetDetailsPrint both ; ["), "SetDetailsPrint both");
	mu_assert_notnull(strstr(script, "  SetDetailsPrint textonly ; ["), "SetDetailsPrint textonly");
	mu_assert_notnull(strstr(script, "  SetDetailsPrint listonly ; ["), "SetDetailsPrint listonly");
	mu_assert_notnull(strstr(script, "  SetDetailsPrint none ; ["), "SetDetailsPrint none");
	mu_assert_notnull(strstr(script, "  GetErrorLevel $0 ; ["), "GetErrorLevel");
	mu_assert_notnull(strstr(script, "  GetInstDirError $1 ; ["), "GetInstDirError");
	mu_assert_notnull(strstr(script, "  Delete /REBOOTOK \"cfg.ini\" ; ["), "Delete /REBOOTOK (DEL_REBOOT=4)");
	mu_assert_notnull(strstr(script, "  Delete \"cfg.ini\" ; ["), "Delete without /REBOOTOK");
	mu_assert_notnull(strstr(script, "  RMDir \"C:\\App\" ; ["), "plain RMDir (DEL_DIR=1) has no /REBOOTOK");
	mu_assert_notnull(strstr(script, "  RMDir /r /REBOOTOK \"C:\\App\" ; ["), "RMDir /r /REBOOTOK");
	mu_assert_notnull(strstr(script, "  IntOp $1 \"1\" ! ; ["), "IntOp unary !");
	mu_assert_notnull(strstr(script, "  IntOp $2 \"1\" >>> \"2\" ; ["), "IntOp binary >>>");
	mu_assert_notnull(strstr(script, "  EnableWindow \"1\" \"1\" ; ["), "EnableWindow via p[3]!=0");
	mu_assert_notnull(strstr(script, "  HideWindow ; ["), "HideWindow via p[2]!=0");
	mu_assert_notnull(strstr(script, "  Exec \"cmd.exe /c echo hi\" ; ["), "Exec via p[2]==0");
	mu_assert_notnull(strstr(script, "  ExecWait \"cmd.exe /c echo hi\" $0 ; ["), "ExecWait via p[2]!=0");
	mu_assert_notnull(strstr(script, "  GetFileTime \"cfg.ini\" $0 $1 ; ["), "GetFileTime p[2]=file");
	mu_assert_notnull(strstr(script, "  GetDLLVersion \"System.dll\" $0 $1 ; ["), "GetDLLVersion p[2]=file");
	mu_assert_notnull(strstr(script, "  GetDLLVersion /ProductVersion \"System.dll\" $2 $3 ; ["), "GetDLLVersion /ProductVersion");
	mu_assert_notnull(strstr(script, "  CallInstDLL /NOUNLOAD \"System.dll\" \"Call\" ; ["), "CallInstDLL /NOUNLOAD");
	mu_assert_notnull(strstr(script, "  RegDLL \"System.dll\" ; ["), "RegDLL");
	mu_assert_notnull(strstr(script, "  UnRegDLL \"System.dll\" ; ["), "UnRegDLL");
	mu_assert_notnull(strstr(script, "  ExecShell \"open\" \"cmd.exe /c echo hi\" \"1\" ; ["), "ExecShell");
	mu_assert_notnull(strstr(script, "  FlushINI \"cfg.ini\" ; ["), "FlushINI");
	mu_assert_notnull(strstr(script, "  DeleteINISec \"cfg.ini\" \"MainSection\" ; ["), "DeleteINISec");
	mu_assert_notnull(strstr(script, "  DeleteINIStr \"cfg.ini\" \"MainSection\" \"InstallPath\" ; ["), "DeleteINIStr");
	mu_assert_notnull(strstr(script, "  WriteINIStr \"cfg.ini\" \"MainSection\" \"InstallPath\" \"1\" ; ["), "WriteINIStr");
	mu_assert_notnull(strstr(script, "  WriteINIStr \"cfg.ini\" \"MainSection\" \"InstallPath\" \"\" ; ["), "WriteINIStr empty value");
	mu_assert_notnull(strstr(script, "  DeleteRegValue HKCU \"Software\\Demo\" \"InstallPath\" ; ["), "DeleteRegValue");
	mu_assert_notnull(strstr(script, "  DeleteRegValue HKCU \"Software\\Demo\" \"\" ; ["), "DeleteRegValue default value");
	mu_assert_notnull(strstr(script, "  DeleteRegKey /ifempty HKLM \"Software\\Demo\" ; ["), "DeleteRegKey /ifempty");
	mu_assert_notnull(strstr(script, "  WriteRegDWORD HKLM \"Software\\Demo\" \"InstallPath\" \"1\" ; ["), "WriteRegDWORD");
	mu_assert_notnull(strstr(script, "  WriteRegExpandStr HKCR \"Software\\Demo\" \"InstallPath\" \"1\" ; ["), "WriteRegExpandStr");
	mu_assert_notnull(strstr(script, "  WriteRegBin HKU \"Software\\Demo\" \"InstallPath\" ; ["), "WriteRegBin");
	mu_assert_notnull(strstr(script, "datablock_offset=0x42"), "WriteRegBin datablock_offset");
	mu_assert_notnull(strstr(script, "  WriteRegMultiStr HKU \"Software\\Demo\" \"InstallPath\" ; ["), "WriteRegMultiStr");
	mu_assert_notnull(strstr(script, "datablock_offset=0x84"), "WriteRegMultiStr datablock_offset");
	mu_assert_notnull(strstr(script, "  FileOpen $0 \"cfg.ini\" r ; ["), "FileOpen r");
	mu_assert_notnull(strstr(script, "  FileOpen $1 \"cfg.ini\" w ; ["), "FileOpen w");
	mu_assert_notnull(strstr(script, "  FileOpen $2 \"cfg.ini\" a ; ["), "FileOpen a");
	mu_assert_notnull(strstr(script, "  FileRead $0 $1 \"4\" ; ["), "FileRead maxlen");
	mu_assert_notnull(strstr(script, "  FileReadUTF16LE $0 $1 \"4\" ; ["), "FileReadUTF16LE maxlen");
	mu_assert_notnull(strstr(script, "  FileSeek $0 \"1\" SET $1 ; ["), "FileSeek SET");
	mu_assert_notnull(strstr(script, "  FileSeek $0 \"1\" CUR ; ["), "FileSeek CUR");
	mu_assert_notnull(strstr(script, "  FileSeek $0 \"0\" END ; ["), "FileSeek END");
	mu_assert_notnull(strstr(script, "  SectionGetFlags \"0\" $0 ; ["), "SectionGetFlags");
	mu_assert_notnull(strstr(script, "  SectionSetText \"0\" \"MainSection\" ; ["), "SectionSetText");
	mu_assert_notnull(strstr(script, "  LockWindow on ; ["), "LockWindow on");
	mu_assert_notnull(strstr(script, "] op_99(1, 2, 3, 4, 5, 6)"), "unknown custom opcode preserved as comment");

	free(script);
	rz_list_free(list);
	rz_buf_free(arc);
	rz_bin_free(bin);
	mu_end;
}

static bool test_nsis_script_park3_layout_and_uninstaller(void) {
	/* Stored Park-3 Unicode uninstaller archive: WriteUninstaller shifted to raw opcode 66 (+4) */
	RzBuffer *sblk = rz_buf_new_empty(0);
	append_u16_le(sblk, 0);
	ut32 s_un = (ut32)(rz_buf_size(sblk) / 2);
	append_utf16_ascii(sblk, "un.exe");
	ut32 s_alt = (ut32)(rz_buf_size(sblk) / 2);
	append_u16_le(sblk, 0xe001); /* PARK_CODE_VAR */
	append_u16_le(sblk, 0x8015); /* $INSTDIR (21) */
	append_utf16_ascii(sblk, "\\un.exe");
	ut32 s_font = (ut32)(rz_buf_size(sblk) / 2);
	append_utf16_ascii(sblk, "arial.ttf");
	ut32 s_log = (ut32)(rz_buf_size(sblk) / 2);
	append_utf16_ascii(sblk, "park3-log");
	ut32 s_proc = (ut32)(rz_buf_size(sblk) / 2);
	append_utf16_ascii(sblk, "notepad.exe");

	RzBuffer *hdr = rz_buf_new_empty(0);
	ut8 prefix[0x12c] = { 0 };
	for (size_t c = 0; c < 10; c++) {
		rz_write_le32(prefix + 0x6c + c * 4, 0xffffffffU);
	}
	rz_write_le32(prefix + 0x6c, 0); /* un.onInit = 0 */
	(void)append_bytes_checked(hdr, prefix, sizeof(prefix));
	ut32 ent_off = (ut32)rz_buf_size(hdr);
	/* Park-3 shifted raw opcodes: 44=GetFontVersion, 45=GetFontName, 60=FPUTWS, 61=FGETWS, 66=WriteUninstaller, 67=Log, 72=LockWindow, 73=FindProc */
	append_nsis_entry(hdr, 44, 0, (st32)s_font, 0, 0, 0, 0);
	append_nsis_entry(hdr, 45, 1, (st32)s_font, 0, 0, 0, 0);
	append_nsis_entry(hdr, 60, 0, (st32)s_log, 0, 0, 0, 0);
	append_nsis_entry(hdr, 61, 0, 1, 0, 0, 0, 0);
	append_nsis_entry(hdr, 66, (st32)s_un, 0, 0, (st32)s_alt, 0, 0);
	append_nsis_entry(hdr, 67, 0, (st32)s_log, 0, 0, 0, 0); /* LogText (p[0]==0) */
	append_nsis_entry(hdr, 67, 1, 1, 0, 0, 0, 0); /* LogSet on (p[0]!=0) */
	append_nsis_entry(hdr, 72, 1, 0, 0, 0, 0, 0);
	append_nsis_entry(hdr, 73, 0, (st32)s_proc, 0, 0, 0, 0); /* FindProc */
	append_nsis_entry(hdr, 1, 0, 0, 0, 0, 0, 0);
	ut32 str_off = (ut32)rz_buf_size(hdr);
	ut64 sb_sz = 0;
	const ut8 *sb_ptr = rz_buf_data(sblk, &sb_sz);
	(void)append_bytes_checked(hdr, sb_ptr, sb_sz);
	ut32 hdr_len = (ut32)rz_buf_size(hdr);
	ut8 tmp8[8];
	rz_write_le32(tmp8, ent_off);
	rz_write_le32(tmp8 + 4, 10);
	rz_buf_write_at(hdr, 4 + 2 * 8, tmp8, 8);
	rz_write_le32(tmp8, str_off);
	rz_write_le32(tmp8 + 4, 0);
	rz_buf_write_at(hdr, 4 + 3 * 8, tmp8, 8);

	RzBuffer *arc = rz_buf_new_empty(0);
	write_first_header(arc, 5 /* UNINSTALL | NO_CRC */, hdr_len, 28 + 4 + hdr_len);
	append_u32_le(arc, hdr_len);
	ut64 h_sz = 0;
	const ut8 *h_ptr = rz_buf_data(hdr, &h_sz);
	(void)append_bytes_checked(arc, h_ptr, h_sz);
	rz_buf_free(hdr);
	rz_buf_free(sblk);

	RzBin *bin = rz_bin_new();
	const RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nsis", NULL);
	RzList *list = xtr->extractall_from_buffer(bin, arc);
	mu_assert_notnull(list, "Park-3 extractall");
	char *script = slurp_xtr_script(list);
	mu_assert_notnull(script, "Park-3 [NSIS].nsi emitted");

	mu_assert_notnull(strstr(script, "Dialect: NSIS-Park Unicode | Layout: park3"), "Park-3 layout auto-detected");
	mu_assert_notnull(strstr(script, "Function un.onInit"), "un.onInit named for uninstall flag");
	mu_assert_notnull(strstr(script, "  GetFontVersion $0 \"arial.ttf\" ; ["), "Park GetFontVersion decoded");
	mu_assert_notnull(strstr(script, "  GetFontName $1 \"arial.ttf\" ; ["), "Park GetFontName decoded");
	mu_assert_notnull(strstr(script, "  FileWriteUTF16LE $0 \"park3-log\" ; ["), "Park FPUTWS decoded");
	mu_assert_notnull(strstr(script, "  WriteUninstaller \"un.exe\" ; ["), "Park-3 WriteUninstaller decoded");
	mu_assert_notnull(strstr(script, "  LogText \"park3-log\" ; ["), "Park-3 LogText decoded");
	mu_assert_notnull(strstr(script, "  LogSet on ; ["), "Park-3 LogSet on decoded");
	mu_assert_notnull(strstr(script, "  LockWindow off ; ["), "Park-3 LockWindow decoded");
	mu_assert_notnull(strstr(script, "  FindProc $0 \"notepad.exe\" ; ["), "Park-3 FindProc decoded");

	free(script);
	rz_list_free(list);
	rz_buf_free(arc);

	/* NSIS-3 Unicode EW_GETOSINFO (GetKnownFolderPath + ReadMemory) */
	RzBuffer *u3s = rz_buf_new_empty(0);
	append_u16_le(u3s, 0);
	ut32 s_guid = (ut32)(rz_buf_size(u3s) / 2);
	append_u16_le(u3s, 3); /* NSIS3_CODE_VAR */
	append_u16_le(u3s, 0x8095); /* $INSTDIR (21 | 0x80 | 0x8000) */
	append_utf16_ascii(u3s, "{GUID}");
	ut32 s_addr = (ut32)(rz_buf_size(u3s) / 2);
	append_utf16_ascii(u3s, "0x1000");
	ut32 s_sz = (ut32)(rz_buf_size(u3s) / 2);
	append_utf16_ascii(u3s, "4");

	RzBuffer *u3h = rz_buf_new_empty(0);
	ut8 u3p[0x12c] = { 0 };
	(void)append_bytes_checked(u3h, u3p, sizeof(u3p));
	ut32 u3e = (ut32)rz_buf_size(u3h);
	append_nsis_entry(u3h, 65, 0, 0, (st32)s_guid, 0, 0, 0); /* GetKnownFolderPath $0 "..." */
	append_nsis_entry(u3h, 65, 0, 1, (st32)s_addr, 1, (st32)s_sz, 0); /* ReadMemory $1 "0x1000" "4" */
	append_nsis_entry(u3h, 5, 4, 0, 0, 0, 0, 0); /* [2] Call NSIS 3.09+ 19-instr InitPluginsDir at idx 3 */
	/* [3..21] NSIS 3.09+ 19-instruction InitPluginsDir retry loop */
	append_nsis_entry(u3h, 13, 13, 0, -1, 0, 0, 0);
	append_nsis_entry(u3h, 26, (st32)s_guid, 0, 0, 17, 0, 0);
	append_nsis_entry(u3h, 31, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(u3h, 31, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(u3h, 25, 1, 0, 0, 0, 0, 0);
	append_nsis_entry(u3h, 13, 2, 0, 0, 0, 0, 0);
	append_nsis_entry(u3h, 19, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(u3h, 21, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(u3h, 11, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(u3h, 14, 18, 0, 2, 0, 0, 0);
	append_nsis_entry(u3h, 25, 26, 0, 0, 0, 0, 0);
	append_nsis_entry(u3h, 31, 1, 1, 0, 0, 0, 0);
	append_nsis_entry(u3h, 31, 0, 1, 0, 0, 0, 0);
	append_nsis_entry(u3h, 1, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(u3h, 29, 1, 0, 0, 0, 0, 0);
	append_nsis_entry(u3h, 26, 0, 0, 0, 9, 0, 0);
	append_nsis_entry(u3h, 22, 0, (st32)s_guid, 0, 0, 0, 0);
	append_nsis_entry(u3h, 4, 0, 0, 0, 0, 0, 0);
	append_nsis_entry(u3h, 1, 0, 0, 0, 0, 0, 0);
	ut32 u3str = (ut32)rz_buf_size(u3h);
	ut64 u3s_sz = 0;
	const ut8 *u3s_ptr = rz_buf_data(u3s, &u3s_sz);
	(void)append_bytes_checked(u3h, u3s_ptr, u3s_sz);
	ut32 u3h_len = (ut32)rz_buf_size(u3h);
	rz_write_le32(tmp8, u3e);
	rz_write_le32(tmp8 + 4, 22);
	rz_buf_write_at(u3h, 4 + 2 * 8, tmp8, 8);
	rz_write_le32(tmp8, u3str);
	rz_write_le32(tmp8 + 4, 0);
	rz_buf_write_at(u3h, 4 + 3 * 8, tmp8, 8);

	RzBuffer *u3arc = rz_buf_new_empty(0);
	write_first_header(u3arc, 4, u3h_len, 28 + 4 + u3h_len);
	append_u32_le(u3arc, u3h_len);
	ut64 u3h_sz = 0;
	const ut8 *u3h_ptr = rz_buf_data(u3h, &u3h_sz);
	(void)append_bytes_checked(u3arc, u3h_ptr, u3h_sz);
	rz_buf_free(u3h);
	rz_buf_free(u3s);

	RzList *u3l = xtr->extractall_from_buffer(bin, u3arc);
	mu_assert_notnull(u3l, "NSIS-3 Unicode extractall");
	char *u3script = slurp_xtr_script(u3l);
	mu_assert_notnull(u3script, "NSIS-3 [NSIS].nsi emitted");
	mu_assert_notnull(strstr(u3script, "Dialect: NSIS-3 Unicode"), "NSIS-3 Unicode dialect");
	mu_assert_notnull(strstr(u3script, "  GetKnownFolderPath $0 \"$INSTDIR{GUID}\" ; ["), "GetKnownFolderPath decoded");
	mu_assert_notnull(strstr(u3script, "  ReadMemory $1 \"0x1000\" \"4\" ; ["), "ReadMemory decoded");
	mu_assert_notnull(strstr(u3script, "  InitPluginsDir ; [0002] Call func_3"), "NSIS 3.09+ InitPluginsDir call recognized");
	mu_assert_notnull(strstr(u3script, "Function InitPluginsDir ; func_3"), "NSIS 3.09+ InitPluginsDir function recognized");
	mu_assert_notnull(strstr(u3script, "  ClearErrors ; [0008]"), "NSIS 3.10 ClearErrors with p[1]==0");
	free(u3script);
	rz_list_free(u3l);
	rz_buf_free(u3arc);

	rz_bin_free(bin);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_bounded_decompression_helpers);
	mu_run_test(test_nsis_non_solid_lzma_bcj_and_unreferenced);
	mu_run_test(test_nsis_solid_lzma);
	mu_run_test(test_nsis_pe_unaligned_zlib_unicode_uninstaller);
	mu_run_test(test_nsis_solid_zlib_and_park_unicode);
	mu_run_test(test_nsis_stored_lifecycle_and_shell_folders);
	mu_run_test(test_nsis_extended_codecs_and_layouts);
	mu_run_test(test_nsis_64bit_unpatched_uninstaller_and_edge_cases);
	mu_run_test(test_nsis_script_decompiler_opcodes);
	mu_run_test(test_nsis_script_park3_layout_and_uninstaller);
	mu_run_test(test_nsis_negative_and_malformed);
	return tests_passed != tests_run;
}

mu_main(all_tests)
