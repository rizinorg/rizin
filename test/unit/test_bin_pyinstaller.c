// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "minunit.h"

static RzBuffer *build_synthetic_pyinstaller(void) {
	RzBuffer *b = rz_buf_new_with_bytes(NULL, 0);
	if (!b) {
		return NULL;
	}
	// Fake PE stub prefix
	ut8 stub[64] = { 'M', 'Z', 0x90, 0x00 };
	rz_buf_append_bytes(b, stub, sizeof(stub));

	ut64 overlay = rz_buf_size(b);

	// Entry 0: compressed Python script ('s')
	const char *script = "print('hello from pyinstaller')\n";
	int slen = (int)strlen(script);
	int clen = 0;
	ut8 *comp = rz_deflatew((const ut8 *)script, slen, NULL, &clen, 15);
	if (!comp || clen <= 0) {
		free(comp);
		rz_buf_free(b);
		return NULL;
	}
	ut32 e0_dpos = (ut32)(rz_buf_size(b) - overlay);
	rz_buf_append_bytes(b, comp, (ut64)clen);
	free(comp);

	// Entry 1: uncompressed data ('x')
	const char *cfg = "CONFIG=1234";
	ut32 e1_dpos = (ut32)(rz_buf_size(b) - overlay);
	ut32 e1_len = (ut32)strlen(cfg);
	rz_buf_append_bytes(b, (const ut8 *)cfg, e1_len);

	// TOC
	ut32 toc_off = (ut32)(rz_buf_size(b) - overlay);
	ut8 hdr[18];

	// TOC entry 0: "main" (4 bytes + NUL -> 18+8=26)
	rz_write_be32(hdr + 0, 26);
	rz_write_be32(hdr + 4, e0_dpos);
	rz_write_be32(hdr + 8, (ut32)clen);
	rz_write_be32(hdr + 12, (ut32)slen);
	hdr[16] = 1;
	hdr[17] = 's';
	rz_buf_append_bytes(b, hdr, 18);
	ut8 n0[8] = "main";
	rz_buf_append_bytes(b, n0, 8);

	// TOC entry 1: "data.txt" (8 bytes + NUL -> 18+12=30)
	rz_write_be32(hdr + 0, 30);
	rz_write_be32(hdr + 4, e1_dpos);
	rz_write_be32(hdr + 8, e1_len);
	rz_write_be32(hdr + 12, e1_len);
	hdr[16] = 0;
	hdr[17] = 'x';
	rz_buf_append_bytes(b, hdr, 18);
	ut8 n1[12] = "data.txt";
	rz_buf_append_bytes(b, n1, 12);

	ut32 toc_len = (ut32)(rz_buf_size(b) - overlay) - toc_off;
	ut32 pkg_len = (ut32)(rz_buf_size(b) - overlay) + 88;

	// Cookie (88 bytes)
	ut8 cookie[88] = { 0 };
	memcpy(cookie, "MEI\x0c\x0b\x0a\x0b\x0e", 8);
	rz_write_be32(cookie + 8, pkg_len);
	rz_write_be32(cookie + 12, toc_off);
	rz_write_be32(cookie + 16, toc_len);
	rz_write_be32(cookie + 20, 314);
	memcpy(cookie + 24, "python314.dll", 13);
	rz_buf_append_bytes(b, cookie, sizeof(cookie));
	return b;
}

static bool test_pyinstaller_xtr_plugin(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.pyinstaller", NULL);
	mu_assert_notnull(xtr, "xtr.pyinstaller registered");

	RzBuffer *b = build_synthetic_pyinstaller();
	mu_assert_notnull(b, "build synthetic pyinstaller");
	mu_assert_true(xtr->check_buffer(b), "check_buffer detects MEI cookie");

	RzBinFile bf = { 0 };
	bf.buf = b;
	bin->cur = &bf;
	mu_assert_true(xtr->load(bin), "load succeeded");
	mu_assert_ptreq(bf.curxtr, xtr, "load sets curxtr");
	mu_assert_eq(xtr->size(bin), 2, "2 entries in TOC");

	RzList *all = xtr->extractall_from_buffer(bin, b);
	mu_assert_notnull(all, "extractall_from_buffer");
	mu_assert_eq(rz_list_length(all), 2, "extracted 2 entries");

	RzBinXtrData *d0 = rz_list_get_n(all, 0);
	mu_assert_notnull(d0, "entry 0");
	mu_assert_streq(d0->metadata->libname, "main", "entry 0 name");
	mu_assert_streq(d0->metadata->arch, "pyc", "entry 0 arch");
	mu_assert_streq(d0->metadata->machine, "Script", "entry 0 type");
	mu_assert_eq(d0->metadata->bits, 8, "python 3.14 bit-width is 8");
	mu_assert_streq(d0->metadata->type, "Python 314", "python version 314 in type");
	ut8 out0[64] = { 0 };
	rz_buf_read_at(d0->buf, 0, out0, RZ_MIN(sizeof(out0) - 1, rz_buf_size(d0->buf)));
	mu_assert_notnull(strstr((const char *)out0, "hello from pyinstaller"), "entry 0 inflated");

	RzBinXtrData *d1 = rz_list_get_n(all, 1);
	mu_assert_notnull(d1, "entry 1");
	mu_assert_streq(d1->metadata->libname, "data.txt", "entry 1 name");
	mu_assert_streq(d1->metadata->arch, "unknown", "entry 1 non-pyc arch is non-NULL");
	mu_assert_eq(d1->metadata->bits, 0, "entry 1 non-pyc bits is 0");
	ut8 out1[32] = { 0 };
	rz_buf_read_at(d1->buf, 0, out1, RZ_MIN(sizeof(out1) - 1, rz_buf_size(d1->buf)));
	mu_assert_streq((const char *)out1, "CONFIG=1234", "entry 1 raw data");

	RzBinXtrData *single = xtr->extract_from_buffer(bin, b, 1);
	mu_assert_notnull(single, "oneshot idx 1");
	rz_bin_xtrdata_free(single);
	mu_assert_null(xtr->extract_from_buffer(bin, b, 99), "oob idx returns NULL");

	rz_list_free(all);
	xtr->destroy(bin);
	rz_buf_free(b);

	// Negative test
	RzBuffer *neg = rz_buf_new_with_bytes((const ut8 *)"not a pyinstaller file", 22);
	mu_assert_false(xtr->check_buffer(neg), "non-pyinstaller returns false");
	rz_buf_free(neg);

	bin->cur = NULL;
	rz_bin_free(bin);
	mu_end;
}

static void append_toc_entry(RzBuffer *b, ut32 dpos, ut32 dlen, ut32 ulen, ut8 cflag, ut8 tcode, const char *name) {
	size_t nlen = strlen(name) + 1;
	size_t padded = (nlen + 3) & ~(size_t)3;
	ut8 hdr[18];
	rz_write_be32(hdr + 0, (ut32)(18 + padded));
	rz_write_be32(hdr + 4, dpos);
	rz_write_be32(hdr + 8, dlen);
	rz_write_be32(hdr + 12, ulen);
	hdr[16] = cflag;
	hdr[17] = tcode;
	rz_buf_append_bytes(b, hdr, sizeof(hdr));
	ut8 *nbuf = calloc(1, padded);
	if (nbuf) {
		memcpy(nbuf, name, nlen);
		rz_buf_append_bytes(b, nbuf, padded);
		free(nbuf);
	}
}

static bool test_pyinstaller_v2_trailing_bytes(void) {
	RzBin *bin = rz_bin_new();
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.pyinstaller", NULL);
	mu_assert_notnull(xtr, "xtr.pyinstaller registered");

	RzBuffer *b = rz_buf_new_with_bytes(NULL, 0);
	ut8 stub[32] = { 'M', 'Z' };
	rz_buf_append_bytes(b, stub, sizeof(stub));
	ut64 overlay = rz_buf_size(b);

	const char *payload = "v2code";
	ut32 plen = (ut32)strlen(payload);
	rz_buf_append_bytes(b, (const ut8 *)payload, plen);

	ut32 toc_off = (ut32)(rz_buf_size(b) - overlay);
	append_toc_entry(b, 0, plen, plen, 0, 's', "mod");
	ut32 toc_len = (ut32)(rz_buf_size(b) - overlay) - toc_off;
	ut32 pkg_len = (ut32)(rz_buf_size(b) - overlay) + 24;

	ut8 cookie[24] = { 0 };
	memcpy(cookie, "MEI\x0c\x0b\x0a\x0b\x0e", 8);
	rz_write_be32(cookie + 8, pkg_len);
	rz_write_be32(cookie + 12, toc_off);
	rz_write_be32(cookie + 16, toc_len);
	rz_write_be32(cookie + 20, 27);
	rz_buf_append_bytes(b, cookie, sizeof(cookie));

	// Append 100 trailing bytes simulating a PE Authenticode signature (>= 64 bytes)
	ut8 sig[100];
	memset(sig, 0xaa, sizeof(sig));
	sig[0] = 0x30;
	sig[1] = 0x82;
	rz_buf_append_bytes(b, sig, sizeof(sig));

	mu_assert_true(xtr->check_buffer(b), "v2 with trailing bytes detected");
	RzList *all = xtr->extractall_from_buffer(bin, b);
	mu_assert_notnull(all, "v2 extractall succeeded");
	mu_assert_eq(rz_list_length(all), 1, "v2 extracted 1 entry");
	RzBinXtrData *d0 = rz_list_get_n(all, 0);
	mu_assert_streq(d0->metadata->libname, "mod", "v2 entry name");
	mu_assert_eq(d0->metadata->bits, 16, "python 2.7 bit-width is 16");
	mu_assert_streq(d0->metadata->type, "Python 27", "python version 27");
	ut8 out[16] = { 0 };
	rz_buf_read_at(d0->buf, 0, out, plen);
	mu_assert_streq((const char *)out, "v2code", "v2 payload matches");

	rz_list_free(all);
	rz_buf_free(b);
	rz_bin_free(bin);
	mu_end;
}

static bool test_pyinstaller_sanitize_and_empty_zlib(void) {
	RzBin *bin = rz_bin_new();
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.pyinstaller", NULL);
	RzBuffer *b = rz_buf_new_with_bytes(NULL, 0);
	ut64 overlay = 0;

	const char *raw = "ok";
	rz_buf_append_bytes(b, (const ut8 *)raw, 2);

	// Valid 0-byte zlib stream (zlib.compress(b""))
	const ut8 empty_z[8] = { 0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01 };
	ut32 ez_pos = (ut32)(rz_buf_size(b) - overlay);
	rz_buf_append_bytes(b, empty_z, sizeof(empty_z));

	ut32 toc_off = (ut32)(rz_buf_size(b) - overlay);
	append_toc_entry(b, 0, 2, 2, 0, 'x', "lib-dynload/_ssl.pyd");
	append_toc_entry(b, 0, 2, 2, 0, 'x', "/../../evil");
	append_toc_entry(b, 0, 2, 2, 0, 'x', "C:\\Win\\..\\x");
	append_toc_entry(b, ez_pos, sizeof(empty_z), 0, 1, 'm', "pkg/__init__");
	ut32 toc_len = (ut32)(rz_buf_size(b) - overlay) - toc_off;
	ut32 pkg_len = (ut32)(rz_buf_size(b) - overlay) + 88;

	ut8 cookie[88] = { 0 };
	memcpy(cookie, "MEI\x0c\x0b\x0a\x0b\x0e", 8);
	rz_write_be32(cookie + 8, pkg_len);
	rz_write_be32(cookie + 12, toc_off);
	rz_write_be32(cookie + 16, toc_len);
	rz_write_be32(cookie + 20, 311);
	memcpy(cookie + 24, "python311.dll", 13);
	rz_buf_append_bytes(b, cookie, sizeof(cookie));

	RzList *all = xtr->extractall_from_buffer(bin, b);
	mu_assert_notnull(all, "extractall succeeded");
	mu_assert_eq(rz_list_length(all), 4, "4 entries extracted incl empty zlib");

	RzBinXtrData *d0 = rz_list_get_n(all, 0);
	mu_assert_streq(d0->metadata->libname, "lib-dynload__ssl.pyd", "nested path sanitized");
	RzBinXtrData *d1 = rz_list_get_n(all, 1);
	mu_assert_streq(d1->metadata->libname, "_______evil", "traversal sanitized");
	RzBinXtrData *d2 = rz_list_get_n(all, 2);
	mu_assert_streq(d2->metadata->libname, "C__Win____x", "windows drive/backslash sanitized");
	RzBinXtrData *d3 = rz_list_get_n(all, 3);
	mu_assert_streq(d3->metadata->libname, "pkg___init__", "empty init sanitized");
	mu_assert_eq(rz_buf_size(d3->buf), 0, "empty compressed entry has size 0");

	rz_list_free(all);
	rz_buf_free(b);
	rz_bin_free(bin);
	mu_end;
}

static bool test_pyinstaller_bomb_dedup_and_isolation(void) {
	RzBin *bin = rz_bin_new();
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.pyinstaller", NULL);
	RzBuffer *b = rz_buf_new_with_bytes(NULL, 0);

	// Compress 64 KiB of zeros, then claim ulen = 1 (mismatch/bomb)
	ut8 *zeros = calloc(1, 65536);
	int zclen = 0;
	ut8 *zcomp = rz_deflatew(zeros, 65536, NULL, &zclen, 15);
	free(zeros);
	mu_assert_notnull(zcomp, "deflate zeros");
	rz_buf_append_bytes(b, zcomp, (ut64)zclen);
	free(zcomp);

	// Valid small compressed entry referenced twice
	const char *hi = "hello";
	int hclen = 0;
	ut8 *hcomp = rz_deflatew((const ut8 *)hi, 5, NULL, &hclen, 15);
	ut32 hi_pos = (ut32)rz_buf_size(b);
	rz_buf_append_bytes(b, hcomp, (ut64)hclen);
	free(hcomp);

	ut32 toc_off = (ut32)rz_buf_size(b);
	append_toc_entry(b, 0, (ut32)zclen, 1, 1, 'x', "bomb");
	append_toc_entry(b, hi_pos, (ut32)hclen, 5, 1, 's', "ok1");
	append_toc_entry(b, hi_pos, (ut32)hclen, 5, 1, 's', "ok2_dup");
	ut32 toc_len = (ut32)rz_buf_size(b) - toc_off;
	ut32 pkg_len = (ut32)rz_buf_size(b) + 88;

	ut8 cookie[88] = { 0 };
	memcpy(cookie, "MEI\x0c\x0b\x0a\x0b\x0e", 8);
	rz_write_be32(cookie + 8, pkg_len);
	rz_write_be32(cookie + 12, toc_off);
	rz_write_be32(cookie + 16, toc_len);
	rz_write_be32(cookie + 20, 314);
	memcpy(cookie + 24, "python314.dll", 13);
	rz_buf_append_bytes(b, cookie, sizeof(cookie));

	// Verify oneshot/oneshotall do not read or overwrite foreign bin->cur->xtr_obj
	int sentinel = 42;
	RzBinFile bf = { 0 };
	bf.buf = b;
	bf.xtr_obj = &sentinel;
	bin->cur = &bf;

	mu_assert_null(xtr->extract_from_buffer(bin, b, 0), "bomb entry exceeding ulen rejected");
	mu_assert_ptreq(bf.xtr_obj, &sentinel, "oneshot left foreign xtr_obj untouched");

	RzList *all = xtr->extractall_from_buffer(bin, b);
	mu_assert_notnull(all, "extractall returned valid entry");
	mu_assert_eq(rz_list_length(all), 1, "bomb rejected and duplicate compressed offset skipped");
	mu_assert_ptreq(bf.xtr_obj, &sentinel, "oneshotall left foreign xtr_obj untouched");
	rz_list_free(all);

	// Verify load/destroy/size refuse unowned or foreign curxtr/xtr_obj
	mu_assert_false(xtr->load(bin), "load refuses unowned xtr_obj");
	mu_assert_eq(xtr->size(bin), 0, "size ignores unowned xtr_obj");
	xtr->destroy(bin);
	mu_assert_ptreq(bf.xtr_obj, &sentinel, "destroy preserves unowned xtr_obj");

	RzBinXtrPlugin other_xtr = { .name = "xtr.other" };
	bf.curxtr = &other_xtr;
	mu_assert_false(xtr->load(bin), "load refuses foreign curxtr");
	mu_assert_eq(xtr->size(bin), 0, "size ignores foreign curxtr");
	xtr->destroy(bin);
	mu_assert_ptreq(bf.xtr_obj, &sentinel, "destroy preserves foreign xtr_obj");

	// Repeated load frees prior xtr_obj
	bf.curxtr = NULL;
	bf.xtr_obj = NULL;
	mu_assert_true(xtr->load(bin), "first load");
	mu_assert_ptreq(bf.curxtr, xtr, "first load sets curxtr");
	mu_assert_true(xtr->load(bin), "second load");
	xtr->destroy(bin);

	bin->cur = NULL;
	rz_buf_free(b);
	rz_bin_free(bin);
	mu_end;
}

static bool test_pyinstaller_rejects_invalid_cookies(void) {
	RzBin *bin = rz_bin_new();
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.pyinstaller", NULL);

	// 1. Entry pointing into cookie (outside pkg_len - csz)
	RzBuffer *b1 = rz_buf_new_with_bytes(NULL, 0);
	append_toc_entry(b1, 0, 100, 100, 0, 'x', "oob");
	ut32 toc_len = (ut32)rz_buf_size(b1);
	ut32 pkg_len = toc_len + 88;
	ut8 cookie[88] = { 0 };
	memcpy(cookie, "MEI\x0c\x0b\x0a\x0b\x0e", 8);
	rz_write_be32(cookie + 8, pkg_len);
	rz_write_be32(cookie + 12, 0);
	rz_write_be32(cookie + 16, toc_len);
	rz_write_be32(cookie + 20, 314);
	memcpy(cookie + 24, "python314.dll", 13);
	rz_buf_append_bytes(b1, cookie, sizeof(cookie));
	mu_assert_false(xtr->check_buffer(b1), "cookie with only OOB TOC entry rejected");
	rz_buf_free(b1);

	// 2. TOC overlapping cookie (toc_off + toc_len > pkg_len - 88)
	RzBuffer *b2 = rz_buf_new_with_bytes(NULL, 0);
	ut8 pad[32] = { 0 };
	rz_buf_append_bytes(b2, pad, sizeof(pad));
	rz_write_be32(cookie + 8, 32 + 88);
	rz_write_be32(cookie + 12, 24);
	rz_write_be32(cookie + 16, 20);
	rz_buf_append_bytes(b2, cookie, sizeof(cookie));
	mu_assert_false(xtr->check_buffer(b2), "TOC overlapping cookie rejected");
	rz_buf_free(b2);

	// 3. Spurious cookie with invalid esz = 4
	RzBuffer *b3 = rz_buf_new_with_bytes(NULL, 0);
	ut8 bad_toc[24] = { 0 };
	rz_write_be32(bad_toc, 4);
	rz_buf_append_bytes(b3, bad_toc, sizeof(bad_toc));
	rz_write_be32(cookie + 8, 24 + 88);
	rz_write_be32(cookie + 12, 0);
	rz_write_be32(cookie + 16, 24);
	rz_buf_append_bytes(b3, cookie, sizeof(cookie));
	mu_assert_false(xtr->check_buffer(b3), "TOC with invalid esz rejected");
	rz_buf_free(b3);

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

static bool test_pyinstaller_real_pe_entry_metadata(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBuffer *pe64 = build_minimal_pe64();
	mu_assert_notnull(pe64, "create pe64");
	ut64 pe_sz = rz_buf_size(pe64);
	ut8 *pe_bytes = malloc((size_t)pe_sz);
	mu_assert_notnull(pe_bytes, "alloc pe_bytes");
	mu_assert_eq(rz_buf_read_at(pe64, 0, pe_bytes, pe_sz), (st64)pe_sz, "read pe64");

	RzBuffer *b = rz_buf_new_with_bytes(pe_bytes, pe_sz);
	ut64 overlay = rz_buf_size(b);
	rz_buf_append_bytes(b, pe_bytes, pe_sz);
	free(pe_bytes);

	ut32 toc_off = (ut32)(rz_buf_size(b) - overlay);
	append_toc_entry(b, 0, (ut32)pe_sz, (ut32)pe_sz, 0, 'b', "python314.dll");
	ut32 toc_len = (ut32)(rz_buf_size(b) - overlay) - toc_off;
	ut32 pkg_len = (ut32)(rz_buf_size(b) - overlay) + 88;

	ut8 cookie[88] = { 0 };
	memcpy(cookie, "MEI\x0c\x0b\x0a\x0b\x0e", 8);
	rz_write_be32(cookie + 8, pkg_len);
	rz_write_be32(cookie + 12, toc_off);
	rz_write_be32(cookie + 16, toc_len);
	rz_write_be32(cookie + 20, 314);
	memcpy(cookie + 24, "python314.dll", 13);
	rz_buf_append_bytes(b, cookie, sizeof(cookie));

	bin->use_xtr = true;
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyi_pe64.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, b, &opt);
	mu_assert_notnull(bf, "open pyinstaller bundle");
	RzBinXtrData *d0 = rz_list_get_n(bf->xtr_data, 0);
	mu_assert_notnull(d0, "entry 0");
	mu_assert_streq(d0->metadata->arch, "x86", "PE64 binary entry arch detected");
	mu_assert_eq(d0->metadata->bits, 64, "PE64 binary entry bits detected");

	mu_assert_true(rz_bin_file_set_xtr_data_as_current_obj(bin, bf, &opt.obj_opts, d0),
		"load extracted PE64 entry");
	mu_assert_notnull(bf->o, "bin object created");
	mu_assert_notnull(bf->o->info, "bin info created");
	mu_assert_streq(bf->o->info->arch, "x86", "o->info->arch preserved");
	mu_assert_eq(bf->o->info->bits, 64, "o->info->bits preserved");

	rz_bin_file_delete(bin, bf);
	rz_buf_free(b);
	rz_buf_free(pe64);
	rz_bin_free(bin);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_pyinstaller_xtr_plugin);
	mu_run_test(test_pyinstaller_v2_trailing_bytes);
	mu_run_test(test_pyinstaller_sanitize_and_empty_zlib);
	mu_run_test(test_pyinstaller_bomb_dedup_and_isolation);
	mu_run_test(test_pyinstaller_rejects_invalid_cookies);
	mu_run_test(test_pyinstaller_real_pe_entry_metadata);
	return tests_passed != tests_run;
}

mu_main(all_tests)
