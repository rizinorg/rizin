// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "minunit.h"

static inline ut32 t_rotl32(ut32 v, ut32 k) {
	return (v << k) | (v >> (32U - k));
}

static void test_lame_crypt(ut8 *buf, size_t len, ut32 seed) {
	ut32 s[17];
	ut32 x = seed;
	for (int i = 0; i < 17; i++) {
		x = 1U - x * 0x53a9b4fbU;
		s[i] = x;
	}
	int p1 = 0, p2 = 10;
	for (int i = 0; i < 9; i++) {
		ut32 v = t_rotl32(s[p1], 9) + t_rotl32(s[p2], 13);
		s[p1] = v;
		p1 = p1 ? (p1 - 1) : 16;
		p2 = p2 ? (p2 - 1) : 16;
	}
	for (size_t i = 0; i < len; i++) {
		ut32 v1 = t_rotl32(s[p1], 9) + t_rotl32(s[p2], 13);
		s[p1] = v1;
		p1 = p1 ? (p1 - 1) : 16;
		p2 = p2 ? (p2 - 1) : 16;
		ut32 v2 = t_rotl32(s[p1], 9) + t_rotl32(s[p2], 13);
		s[p1] = v2;
		p1 = p1 ? (p1 - 1) : 16;
		p2 = p2 ? (p2 - 1) : 16;
		buf[i] ^= (ut8)(v2 >> 24);
	}
}

static bool test_bun_xtr_plugin(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.bun", NULL);
	mu_assert_notnull(xtr, "xtr.bun registered");

	RzBuffer *b = rz_buf_new_with_bytes(NULL, 0);
	// 8-byte host prefix
	ut8 prefix[8] = { 0 };
	rz_buf_append_bytes(b, prefix, 8);
	ut64 base = rz_buf_size(b);

	const char *name0 = "/$bunfs/root/app.js";
	const char *code0 = "console.log('hello bun');\n";
	ut32 n0_off = 0, n0_len = (ut32)strlen(name0);
	rz_buf_append_bytes(b, (const ut8 *)name0, n0_len + 1);
	ut32 c0_off = (ut32)(rz_buf_size(b) - base), c0_len = (ut32)strlen(code0);
	rz_buf_append_bytes(b, (const ut8 *)code0, c0_len);

	// 36-byte module record
	ut32 mod_off = (ut32)(rz_buf_size(b) - base);
	ut8 rec[36] = { 0 };
	rz_write_le32(rec + 0, n0_off);
	rz_write_le32(rec + 4, n0_len);
	rz_write_le32(rec + 8, c0_off);
	rz_write_le32(rec + 12, c0_len);
	rz_buf_append_bytes(b, rec, sizeof(rec));
	ut64 byte_cnt = rz_buf_size(b) - base;

	// 32-byte Offsets + 16-byte trailer
	ut8 offs[32] = { 0 };
	rz_write_le64(offs + 0, byte_cnt);
	rz_write_le32(offs + 8, mod_off);
	rz_write_le32(offs + 12, sizeof(rec));
	rz_buf_append_bytes(b, offs, sizeof(offs));
	rz_buf_append_bytes(b, (const ut8 *)"\n---- Bun! ----\n", 16);

	mu_assert_true(xtr->check_buffer(b), "check_buffer detects Bun trailer");
	RzBinFile bf = { 0 };
	bf.buf = b;
	bin->cur = &bf;
	mu_assert_true(xtr->load(bin), "load succeeded");
	mu_assert_eq(xtr->size(bin), 1, "1 bun module");

	RzList *all = xtr->extractall_from_buffer(bin, b);
	mu_assert_notnull(all, "extractall_from_buffer");
	mu_assert_eq(rz_list_length(all), 1, "extracted 1 module");
	RzBinXtrData *d0 = rz_list_get_n(all, 0);
	mu_assert_streq(d0->metadata->libname, "app.js", "module basename");
	ut8 out[64] = { 0 };
	rz_buf_read_at(d0->buf, 0, out, RZ_MIN(sizeof(out) - 1, rz_buf_size(d0->buf)));
	mu_assert_notnull(strstr((const char *)out, "hello bun"), "extracted JS content");

	RzBinXtrData *one = xtr->extract_from_buffer(bin, b, 0);
	mu_assert_notnull(one, "oneshot idx 0");
	rz_bin_xtrdata_free(one);
	mu_assert_null(xtr->extract_from_buffer(bin, b, 5), "oob idx NULL");

	rz_list_free(all);
	xtr->destroy(bin);
	rz_buf_free(b);

	// Negative Bun check
	RzBuffer *neg = rz_buf_new_with_bytes((const ut8 *)"no bun trailer here", 19);
	mu_assert_false(xtr->check_buffer(neg), "negative bun check");
	rz_buf_free(neg);

	bin->cur = NULL;
	rz_bin_free(bin);
	mu_end;
}

static void append_autoit_sig(RzBuffer *b) {
	static const ut8 sig_masked[24] = {
		0xa3 ^ 0x5a, 0x48 ^ 0x5a, 0x4b ^ 0x5a, 0xbe ^ 0x5a,
		0x98 ^ 0x5a, 0x6c ^ 0x5a, 0x4a ^ 0x5a, 0xa9 ^ 0x5a,
		0x99 ^ 0x5a, 0x4c ^ 0x5a, 0x53 ^ 0x5a, 0x0a ^ 0x5a,
		0x86 ^ 0x5a, 0xd6 ^ 0x5a, 0x48 ^ 0x5a, 0x7d ^ 0x5a,
		'A' ^ 0x5a, 'U' ^ 0x5a, '3' ^ 0x5a, '!' ^ 0x5a,
		'E' ^ 0x5a, 'A' ^ 0x5a, '0' ^ 0x5a, '6' ^ 0x5a
	};
	volatile ut8 mask = 0x5a;
	ut8 sig[24];
	for (size_t i = 0; i < sizeof(sig); i++) {
		sig[i] = sig_masked[i] ^ mask;
	}
	rz_buf_append_bytes(b, sig, sizeof(sig));
}

static void append_autoit_entry(RzBuffer *b, const char *tstr, const char *pstr, bool compressed,
	const ut8 *payload, ut32 psz, ut32 uncomp_sz) {
	ut8 tag[4] = { 'F', 'I', 'L', 'E' };
	test_lame_crypt(tag, 4, 0x18eeU);
	rz_buf_append_bytes(b, tag, 4);

	ut32 tlen = (ut32)strlen(tstr);
	ut8 u4[4];
	rz_write_le32(u4, tlen ^ 0xadbcU);
	rz_buf_append_bytes(b, u4, 4);
	if (tlen > 0) {
		ut8 *tbuf = calloc(tlen, 2);
		for (ut32 i = 0; i < tlen; i++) {
			rz_write_le16(tbuf + i * 2, (ut16)tstr[i]);
		}
		test_lame_crypt(tbuf, tlen * 2, 0xb33fU + tlen);
		rz_buf_append_bytes(b, tbuf, tlen * 2);
		free(tbuf);
	}

	ut32 plen = (ut32)strlen(pstr);
	rz_write_le32(u4, plen ^ 0xf820U);
	rz_buf_append_bytes(b, u4, 4);
	if (plen > 0) {
		ut8 *pbuf = calloc(plen, 2);
		for (ut32 i = 0; i < plen; i++) {
			rz_write_le16(pbuf + i * 2, (ut16)pstr[i]);
		}
		test_lame_crypt(pbuf, plen * 2, 0xf479U + plen);
		rz_buf_append_bytes(b, pbuf, plen * 2);
		free(pbuf);
	}

	ut8 meta29[29] = { 0 };
	meta29[0] = compressed ? 1 : 0;
	rz_write_le32(meta29 + 1, psz ^ 0x87bcU);
	rz_write_le32(meta29 + 5, uncomp_sz ^ 0x87bcU);
	rz_write_le32(meta29 + 9, 0 ^ 0xa685U);
	rz_buf_append_bytes(b, meta29, 29);

	if (psz > 0) {
		ut8 *pdata = malloc(psz);
		memcpy(pdata, payload, psz);
		test_lame_crypt(pdata, psz, 0x2477U);
		rz_buf_append_bytes(b, pdata, psz);
		free(pdata);
	}
}

static bool test_autoit_xtr_plugin(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.autoit", NULL);
	mu_assert_notnull(xtr, "xtr.autoit registered");

	RzBuffer *b = rz_buf_new_with_bytes(NULL, 0);
	ut8 md5[16] = { 0 };
	// Leading decoy signature without valid FILE header must be skipped.
	append_autoit_sig(b);
	rz_buf_append_bytes(b, md5, sizeof(md5));
	rz_buf_append_bytes(b, (const ut8 *)"NOPE", 4);
	mu_assert_false(xtr->check_buffer(b), "bare decoy sig rejected");

	append_autoit_sig(b);
	rz_buf_append_bytes(b, md5, sizeof(md5));

	// Uncompressed payload: "MsgBox(0,'hi','ok')"
	const char *payload_src = "MsgBox(0,'hi','ok')";
	ut32 psz = (ut32)strlen(payload_src);
	append_autoit_entry(b, ">>>AUTOIT SCRIPT<<<", "test.au3", false, (const ut8 *)payload_src, psz, psz);

	mu_assert_true(xtr->check_buffer(b), "check_buffer detects AU3!EA06 after decoy");
	RzBinFile bf = { 0 };
	bf.buf = b;
	bin->cur = &bf;
	mu_assert_true(xtr->load(bin), "load succeeded");
	mu_assert_true(xtr->load(bin), "repeat load frees prior object");
	mu_assert_eq(xtr->size(bin), 1, "1 AutoIt entry");

	RzList *all = xtr->extractall_from_buffer(bin, b);
	mu_assert_notnull(all, "extractall_from_buffer");
	mu_assert_eq(rz_list_length(all), 1, "extracted 1 entry");
	RzBinXtrData *d0 = rz_list_get_n(all, 0);
	mu_assert_streq(d0->metadata->libname, "test.au3", "entry path");
	mu_assert_streq(d0->metadata->machine, ">>>AUTOIT SCRIPT<<<", "entry type tag");
	ut8 out[64] = { 0 };
	rz_buf_read_at(d0->buf, 0, out, RZ_MIN(sizeof(out) - 1, rz_buf_size(d0->buf)));
	mu_assert_streq((const char *)out, payload_src, "decrypted AutoIt payload");

	rz_list_free(all);
	xtr->destroy(bin);
	rz_buf_free(b);

	// Empty path falls back to sanitized type_tag; corrupt compressed stream is rejected.
	RzBuffer *b2 = rz_buf_new_with_bytes(NULL, 0);
	append_autoit_sig(b2);
	rz_buf_append_bytes(b2, md5, sizeof(md5));
	append_autoit_entry(b2, ">>>AUTOIT SCRIPT<<<", "", false, (const ut8 *)"ok", 2, 2);
	// Truncated EA06 bitstream claiming 4 uncompressed bytes (only 1 literal bit present).
	const ut8 trunc_ea06[10] = { 'E', 'A', '0', '6', 0, 0, 0, 4, 0x80, 0x00 };
	append_autoit_entry(b2, "FILE", "trunc.bin", true, trunc_ea06, sizeof(trunc_ea06), 4);
	// Mismatched uncomp_size (header says 1, entry says 4).
	const ut8 bad_sz_ea06[10] = { 'E', 'A', '0', '6', 0, 0, 0, 1, 0xa0, 0x80 };
	append_autoit_entry(b2, "FILE", "badsz.bin", true, bad_sz_ea06, sizeof(bad_sz_ea06), 4);
	RzList *all2 = xtr->extractall_from_buffer(bin, b2);
	mu_assert_notnull(all2, "extractall with fallback name");
	mu_assert_eq(rz_list_length(all2), 1, "corrupt/truncated compressed entries skipped");
	RzBinXtrData *f0 = rz_list_get_n(all2, 0);
	mu_assert_streq(f0->metadata->libname, "___AUTOIT SCRIPT___", "sanitized fallback name");
	rz_list_free(all2);
	rz_buf_free(b2);

	bin->cur = NULL;
	rz_bin_free(bin);
	mu_end;
}

static bool test_nodesea_xtr_plugin(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.nodesea", NULL);
	mu_assert_notnull(xtr, "xtr.nodesea registered");

	RzBuffer *b = rz_buf_new_with_bytes(NULL, 0);
	const char *sentinel = "NODE_SEA_BLOB\0";
	rz_buf_append_bytes(b, (const ut8 *)sentinel, 14);
	ut8 hdr[16];
	rz_write_le32(hdr + 0, 0x143da20U);
	rz_write_le32(hdr + 4, 0);
	const char *path = "index.js";
	rz_write_le64(hdr + 8, strlen(path));
	rz_buf_append_bytes(b, hdr, 16);
	rz_buf_append_bytes(b, (const ut8 *)path, strlen(path));
	const char *code = "console.log('hello nodesea');";
	ut8 clen[8];
	rz_write_le64(clen, strlen(code));
	rz_buf_append_bytes(b, clen, 8);
	rz_buf_append_bytes(b, (const ut8 *)code, strlen(code));

	mu_assert_true(xtr->check_buffer(b), "check_buffer detects Node SEA blob");
	RzBinFile bf = { 0 };
	bf.buf = b;
	bin->cur = &bf;
	mu_assert_true(xtr->load(bin), "load succeeded");
	mu_assert_eq(xtr->size(bin), 1, "1 SEA blob");

	RzList *all = xtr->extractall_from_buffer(bin, b);
	mu_assert_notnull(all, "extractall_from_buffer");
	mu_assert_eq(rz_list_length(all), 1, "extracted 1 blob");
	RzBinXtrData *d0 = rz_list_get_n(all, 0);
	mu_assert_streq(d0->metadata->libname, "index.js", "code_path");
	ut8 out[64] = { 0 };
	rz_buf_read_at(d0->buf, 0, out, RZ_MIN(sizeof(out) - 1, rz_buf_size(d0->buf)));
	mu_assert_streq((const char *)out, code, "extracted SEA JS");

	RzBinXtrData *one = xtr->extract_from_buffer(bin, b, 0);
	mu_assert_notnull(one, "oneshot idx 0");
	rz_bin_xtrdata_free(one);
	mu_assert_null(xtr->extract_from_buffer(bin, b, 2), "oob idx NULL");

	rz_list_free(all);
	xtr->destroy(bin);
	rz_buf_free(b);

	// Negative checks
	RzBuffer *neg = rz_buf_new_with_bytes((const ut8 *)"plain data", 10);
	mu_assert_false(xtr->check_buffer(neg), "negative nodesea check");
	rz_buf_free(neg);

	bin->cur = NULL;
	rz_bin_free(bin);
	mu_end;
}

static void append_nodesea_blob(RzBuffer *b, const char *path, const char *code) {
	ut8 hdr[16];
	rz_write_le32(hdr + 0, 0x143da20U);
	rz_write_le32(hdr + 4, 0);
	rz_write_le64(hdr + 8, strlen(path));
	rz_buf_append_bytes(b, hdr, sizeof(hdr));
	rz_buf_append_bytes(b, (const ut8 *)path, strlen(path));
	ut8 clen[8];
	rz_write_le64(clen, strlen(code));
	rz_buf_append_bytes(b, clen, sizeof(clen));
	rz_buf_append_bytes(b, (const ut8 *)code, strlen(code));
}

static bool test_nodesea_and_bun_validation_and_overlap(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinXtrPlugin *bun = ht_sp_find(bin->binxtrs, "xtr.bun", NULL);
	RzBinXtrPlugin *autoit = ht_sp_find(bin->binxtrs, "xtr.autoit", NULL);
	RzBinXtrPlugin *sea = ht_sp_find(bin->binxtrs, "xtr.nodesea", NULL);
	mu_assert_notnull(bun, "xtr.bun registered");
	mu_assert_notnull(autoit, "xtr.autoit registered");
	mu_assert_notnull(sea, "xtr.nodesea registered");

	// Bun trailer with valid Offsets bounds but invalid module table must be rejected.
	RzBuffer *bad_bun = rz_buf_new_with_bytes(NULL, 0);
	ut8 zeros[64] = { 0 };
	rz_buf_append_bytes(bad_bun, zeros, sizeof(zeros));
	ut8 offs[32] = { 0 };
	rz_write_le64(offs + 0, 64);
	rz_write_le32(offs + 8, 0);
	rz_write_le32(offs + 12, 36);
	rz_buf_append_bytes(bad_bun, offs, sizeof(offs));
	rz_buf_append_bytes(bad_bun, (const ut8 *)"\n---- Bun! ----\n", 16);
	mu_assert_false(bun->check_buffer(bad_bun), "bun rejects invalid module table");
	rz_buf_free(bad_bun);

	// Node SEA: nested path and Windows-invalid chars sanitized; decoy non-JS skipped for .js.
	RzBuffer *sb = rz_buf_new_with_bytes(NULL, 0);
	append_nodesea_blob(sb, "decoy.dat", "xx");
	append_nodesea_blob(sb, "../../dir/app:v1*.js", "1+1;");
	mu_assert_true(sea->check_buffer(sb), "nodesea skips decoy for .js candidate");
	RzBinFile bf = { 0 };
	bf.buf = sb;
	bin->cur = &bf;
	RzBinXtrData *sd = sea->extract_from_buffer(bin, sb, 0);
	mu_assert_notnull(sd, "nodesea oneshot");
	mu_assert_streq(sd->metadata->libname, "app_v1_.js", "nodesea sanitized libname");
	mu_assert_null(bf.xtr_obj, "oneshot does not cache on bin->cur->xtr_obj");
	rz_bin_xtrdata_free(sd);
	rz_buf_free(sb);

	// Node SEA: non-JS candidate rejected without sentinel, accepted when sentinel follows.
	RzBuffer *no_sent = rz_buf_new_with_bytes(NULL, 0);
	append_nodesea_blob(no_sent, "bundle.txt", "1+1;");
	mu_assert_false(sea->check_buffer(no_sent), "non-js rejected without sentinel");
	rz_buf_append_bytes(no_sent, (const ut8 *)"NODE_SEA_BLOB", 13);
	mu_assert_true(sea->check_buffer(no_sent), "non-js accepted with trailing sentinel");
	rz_buf_free(no_sent);

	// Overlapping Node SEA + Bun in one buffer must not confuse bin->cur->xtr_obj.
	RzBuffer *combo = rz_buf_new_with_bytes(NULL, 0);
	append_nodesea_blob(combo, "entry.js", "console.log(1);");
	ut64 base = rz_buf_size(combo);
	const char *bname = "/$bunfs/root/a<b>c?.js";
	const char *bcode = "console.log(2);";
	ut32 nlen = (ut32)strlen(bname), clen = (ut32)strlen(bcode);
	rz_buf_append_bytes(combo, (const ut8 *)bname, nlen + 1);
	ut32 coff = (ut32)(rz_buf_size(combo) - base);
	rz_buf_append_bytes(combo, (const ut8 *)bcode, clen);
	ut32 moff = (ut32)(rz_buf_size(combo) - base);
	ut8 rec[36] = { 0 };
	rz_write_le32(rec + 4, nlen);
	rz_write_le32(rec + 8, coff);
	rz_write_le32(rec + 12, clen);
	rz_buf_append_bytes(combo, rec, sizeof(rec));
	ut64 bcnt = rz_buf_size(combo) - base;
	memset(offs, 0, sizeof(offs));
	rz_write_le64(offs + 0, bcnt);
	rz_write_le32(offs + 8, moff);
	rz_write_le32(offs + 12, sizeof(rec));
	rz_buf_append_bytes(combo, offs, sizeof(offs));
	rz_buf_append_bytes(combo, (const ut8 *)"\n---- Bun! ----\n", 16);

	RzBinFile cbf = { 0 };
	cbf.buf = combo;
	bin->cur = &cbf;
	mu_assert_true(sea->load(bin), "load nodesea on combo");
	mu_assert_false(bun->load(bin), "bun load refuses foreign curxtr");
	mu_assert_eq(bun->size(bin), 0, "bun size ignores foreign curxtr");
	mu_assert_eq(autoit->size(bin), 0, "autoit size ignores foreign curxtr");
	RzList *blist = bun->extractall_from_buffer(bin, combo);
	mu_assert_notnull(blist, "bun extractall works while nodesea is loaded");
	RzBinXtrData *bd = rz_list_get_n(blist, 0);
	mu_assert_streq(bd->metadata->libname, "a_b_c_.js", "bun sanitizes windows-invalid chars");
	rz_list_free(blist);
	bun->destroy(bin);
	mu_assert_notnull(cbf.xtr_obj, "bun destroy does not free foreign xtr_obj");
	sea->destroy(bin);
	mu_assert_null(cbf.xtr_obj, "nodesea destroy frees own xtr_obj");

	rz_buf_free(combo);
	bin->cur = NULL;
	rz_bin_free(bin);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_bun_xtr_plugin);
	mu_run_test(test_autoit_xtr_plugin);
	mu_run_test(test_nodesea_xtr_plugin);
	mu_run_test(test_nodesea_and_bun_validation_and_overlap);
	return tests_passed != tests_run;
}

mu_main(all_tests)
