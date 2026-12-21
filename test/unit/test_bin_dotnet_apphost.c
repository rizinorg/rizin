// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "minunit.h"

static const ut8 BUNDLE_SIG[32] = {
	0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38,
	0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
	0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18,
	0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae
};

static void append_7bit_str(RzBuffer *b, const char *s) {
	ut8 len = (ut8)strlen(s);
	rz_buf_append_bytes(b, &len, 1);
	rz_buf_append_bytes(b, (const ut8 *)s, len);
}

static RzBuffer *build_synthetic_apphost_v6(void) {
	RzBuffer *b = rz_buf_new_with_bytes(NULL, 0);
	// 1. Native host stub prefix (0x100 bytes) + 8-byte placeholder header offset + 32-byte bundle sig
	ut8 stub[0x100];
	memset(stub, 0x90, sizeof(stub));
	rz_buf_append_bytes(b, stub, sizeof(stub));
	ut64 sig_off_pos = rz_buf_size(b);
	ut8 zero8[8] = { 0 };
	rz_buf_append_bytes(b, zero8, 8);
	rz_buf_append_bytes(b, BUNDLE_SIG, 32);

	// 2. Entry 0: uncompressed managed assembly ("App.dll")
	ut64 e0_off = rz_buf_size(b);
	const char *e0_data = "MZ_FAKE_DOTNET_DLL_PAYLOAD_123456";
	ut64 e0_sz = strlen(e0_data);
	rz_buf_append_bytes(b, (const ut8 *)e0_data, e0_sz);

	// 3. Entry 1: zlib-compressed runtimeconfig.json
	ut64 e1_off = rz_buf_size(b);
	const char *e1_plain = "{\"runtimeOptions\":{\"tfm\":\"net8.0\",\"framework\":{\"name\":\"Microsoft.NETCore.App\"}}}";
	int e1_plain_len = (int)strlen(e1_plain);
	int comp_len = 0;
	ut8 *comp = rz_deflate((const ut8 *)e1_plain, e1_plain_len, NULL, &comp_len);
	if (!comp || comp_len <= 0) {
		free(comp);
		rz_buf_free(b);
		return NULL;
	}
	rz_buf_append_bytes(b, comp, (ut64)comp_len);
	free(comp);

	// 4. Entry 2: raw-deflate compressed deps.json (RFC 1951, wbits=-15)
	ut64 e2_off = rz_buf_size(b);
	const char *e2_plain = "{\"runtimeTarget\":{\"name\":\".NETCoreApp,Version=v8.0\"}}";
	int e2_plain_len = (int)strlen(e2_plain);
	int raw_comp_len = 0;
	ut8 *raw_comp = rz_deflatew((const ut8 *)e2_plain, e2_plain_len, NULL, &raw_comp_len, -15);
	if (!raw_comp || raw_comp_len <= 0) {
		free(raw_comp);
		rz_buf_free(b);
		return NULL;
	}
	rz_buf_append_bytes(b, raw_comp, (ut64)raw_comp_len);
	free(raw_comp);

	// 5. Bundle Manifest Header v6.0
	ut64 hdr_off = rz_buf_size(b);
	ut8 u4[4], u8[8];
	rz_write_le32(u4, 6); // major=6
	rz_buf_append_bytes(b, u4, 4);
	rz_write_le32(u4, 0); // minor=0
	rz_buf_append_bytes(b, u4, 4);
	rz_write_le32(u4, 3); // file_count=3
	rz_buf_append_bytes(b, u4, 4);
	append_7bit_str(b, "test-bundle-v6");
	// v2+ metadata (40 bytes)
	ut8 meta40[40] = { 0 };
	rz_write_le64(meta40 + 0, e2_off);
	rz_write_le64(meta40 + 8, (ut64)raw_comp_len);
	rz_write_le64(meta40 + 16, e1_off);
	rz_write_le64(meta40 + 24, (ut64)comp_len);
	rz_buf_append_bytes(b, meta40, 40);

	// Entry 0: Assembly, uncompressed
	rz_write_le64(u8, e0_off);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, e0_sz);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 0);
	rz_buf_append_bytes(b, u8, 8);
	ut8 t1 = 1;
	rz_buf_append_bytes(b, &t1, 1);
	append_7bit_str(b, "App.dll");

	// Entry 1: RuntimeConfigJson, zlib compressed
	rz_write_le64(u8, e1_off);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, (ut64)e1_plain_len);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, (ut64)comp_len);
	rz_buf_append_bytes(b, u8, 8);
	ut8 t4 = 4;
	rz_buf_append_bytes(b, &t4, 1);
	append_7bit_str(b, "App.runtimeconfig.json");

	// Entry 2: DepsJson, raw-deflate compressed
	rz_write_le64(u8, e2_off);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, (ut64)e2_plain_len);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, (ut64)raw_comp_len);
	rz_buf_append_bytes(b, u8, 8);
	ut8 t3 = 3;
	rz_buf_append_bytes(b, &t3, 1);
	append_7bit_str(b, "App.deps.json");

	// Patch header offset right before signature
	rz_write_le64(u8, hdr_off);
	rz_buf_write_at(b, sig_off_pos, u8, 8);
	return b;
}

static bool test_dotnet_apphost_xtr_plugin(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	const RzBinXtrPlugin *xtr = rz_bin_xtrplugin_get(bin, "xtr.dotnet_apphost");
	mu_assert_notnull(xtr, "xtr.dotnet_apphost plugin registered");

	RzBuffer *b = build_synthetic_apphost_v6();
	mu_assert_notnull(b, "build synthetic v6 bundle");
	mu_assert_true(xtr->check_buffer(b), "check_buffer detects bundle signature");

	RzBinFile bf = { 0 };
	bf.buf = b;
	bin->cur = &bf;
	mu_assert_true(xtr->load(bin), "xtr load succeeded");
	mu_assert_eq(xtr->size(bin), 3, "3 entries in bundle");

	RzList *all = xtr->extractall_from_buffer(bin, b);
	mu_assert_notnull(all, "extractall_from_buffer");
	mu_assert_eq(rz_list_length(all), 3, "extracted all 3 entries");

	RzBinXtrData *d0 = rz_list_get_n(all, 0);
	mu_assert_notnull(d0, "entry 0");
	mu_assert_streq(d0->metadata->libname, "App.dll", "entry 0 path");
	mu_assert_null(d0->metadata->arch, "entry 0 arch unset");
	mu_assert_eq(d0->metadata->bits, 0, "entry 0 bits unset");
	mu_assert_neq(d0->offset, 0, "uncompressed entry keeps outer offset");
	ut8 out0[64] = { 0 };
	rz_buf_read_at(d0->buf, 0, out0, RZ_MIN(sizeof(out0) - 1, rz_buf_size(d0->buf)));
	mu_assert_streq((const char *)out0, "MZ_FAKE_DOTNET_DLL_PAYLOAD_123456", "entry 0 content matches");

	RzBinXtrData *d1 = rz_list_get_n(all, 1);
	mu_assert_notnull(d1, "entry 1");
	mu_assert_streq(d1->metadata->libname, "App.runtimeconfig.json", "entry 1 path");
	mu_assert_eq(d1->offset, 0, "zlib entry offset is 0");
	ut8 out1[128] = { 0 };
	rz_buf_read_at(d1->buf, 0, out1, RZ_MIN(sizeof(out1) - 1, rz_buf_size(d1->buf)));
	mu_assert_notnull(strstr((const char *)out1, "Microsoft.NETCore.App"), "entry 1 zlib inflated");

	RzBinXtrData *d2 = rz_list_get_n(all, 2);
	mu_assert_notnull(d2, "entry 2");
	mu_assert_streq(d2->metadata->libname, "App.deps.json", "entry 2 path");
	mu_assert_eq(d2->offset, 0, "raw-deflate entry offset is 0");
	ut8 out2[128] = { 0 };
	rz_buf_read_at(d2->buf, 0, out2, RZ_MIN(sizeof(out2) - 1, rz_buf_size(d2->buf)));
	mu_assert_notnull(strstr((const char *)out2, ".NETCoreApp,Version=v8.0"), "entry 2 raw-deflate inflated");

	mu_assert_null(xtr->extract_from_buffer(bin, b, 99), "out-of-range idx returns NULL");

	rz_list_free(all);
	// Repeated load must not leak the previous bundle
	mu_assert_true(xtr->load(bin), "repeated xtr load succeeded");
	xtr->destroy(bin);
	bin->cur = NULL;
	rz_buf_free(b);

	// Negative test: plain buffer without bundle signature
	RzBuffer *plain = rz_buf_new_with_bytes((const ut8 *)"not a dotnet bundle at all................................", 58);
	mu_assert_false(xtr->check_buffer(plain), "non-bundle rejected");
	rz_buf_free(plain);

	rz_bin_free(bin);
	mu_end;
}

static bool test_dotnet_apphost_oneshot_isolation(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	const RzBinXtrPlugin *xtr = rz_bin_xtrplugin_get(bin, "xtr.dotnet_apphost");
	mu_assert_notnull(xtr, "xtr plugin");

	RzBuffer *b = build_synthetic_apphost_v6();
	mu_assert_notnull(b, "build bundle");

	// Works when bin->cur is NULL
	bin->cur = NULL;
	RzBinXtrData *d0 = xtr->extract_from_buffer(bin, b, 0);
	mu_assert_notnull(d0, "oneshot with NULL bin->cur");
	rz_bin_xtrdata_free(d0);

	// Must not read/overwrite/free foreign xtr_obj on bin->cur
	RzBinXtrPlugin other_xtr = { .name = "xtr.other" };
	RzBinFile bf = { 0 };
	int sentinel = 42;
	bf.buf = b;
	bf.curxtr = &other_xtr;
	bf.xtr_obj = &sentinel;
	bin->cur = &bf;

	mu_assert_false(xtr->load(bin), "load refuses to overwrite foreign xtr_obj");
	mu_assert_ptreq(bf.xtr_obj, &sentinel, "foreign xtr_obj preserved after load");

	RzList *all = xtr->extractall_from_buffer(bin, b);
	mu_assert_notnull(all, "oneshotall with foreign bin->cur->xtr_obj");
	mu_assert_eq(rz_list_length(all), 3, "extracted 3 entries");
	mu_assert_ptreq(bf.xtr_obj, &sentinel, "foreign xtr_obj untouched by oneshotall");
	rz_list_free(all);

	d0 = xtr->extract_from_buffer(bin, b, 0);
	mu_assert_notnull(d0, "oneshot with foreign bin->cur->xtr_obj");
	mu_assert_ptreq(bf.xtr_obj, &sentinel, "foreign xtr_obj untouched by oneshot");
	rz_bin_xtrdata_free(d0);

	bin->cur = NULL;
	rz_buf_free(b);
	rz_bin_free(bin);
	mu_end;
}

static bool test_dotnet_apphost_edge_cases(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	const RzBinXtrPlugin *xtr = rz_bin_xtrplugin_get(bin, "xtr.dotnet_apphost");
	mu_assert_notnull(xtr, "xtr plugin");

	RzBuffer *b = rz_buf_new_with_bytes(NULL, 0);
	ut8 pad[16] = { 0x41 };
	rz_buf_append_bytes(b, pad, sizeof(pad));

	// Decoy header at offset 16: v2 header with 0 valid entries (should be skipped)
	ut64 decoy_hdr = rz_buf_size(b);
	ut8 u4[4], u8[8];
	rz_write_le32(u4, 2);
	rz_buf_append_bytes(b, u4, 4);
	rz_write_le32(u4, 0);
	rz_buf_append_bytes(b, u4, 4);
	rz_write_le32(u4, 1);
	rz_buf_append_bytes(b, u4, 4);
	append_7bit_str(b, "decoy");
	ut8 meta40[40] = { 0 };
	rz_buf_append_bytes(b, meta40, 40);
	// Entry with out-of-bounds offset
	rz_write_le64(u8, 0x999999);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 10);
	rz_buf_append_bytes(b, u8, 8);
	ut8 t1 = 1;
	rz_buf_append_bytes(b, &t1, 1);
	append_7bit_str(b, "bad.dll");

	// Decoy signature pointing to decoy_hdr
	rz_write_le64(u8, decoy_hdr);
	rz_buf_append_bytes(b, u8, 8);
	rz_buf_append_bytes(b, BUNDLE_SIG, 32);
	mu_assert_false(xtr->check_buffer(b), "decoy bundle with 0 valid entries rejected");

	// Real payloads
	ut64 p_data = rz_buf_size(b);
	rz_buf_append_bytes(b, (const ut8 *)"OK", 2);
	ut64 p_empty_deflate = rz_buf_size(b);
	const ut8 empty_deflate[2] = { 0x03, 0x00 };
	rz_buf_append_bytes(b, empty_deflate, 2);
	ut64 p_mismatch = rz_buf_size(b);
	int comp_len = 0;
	ut8 *comp = rz_deflatew((const ut8 *)"0123456789abcdef", 16, NULL, &comp_len, -15);
	mu_assert_notnull(comp, "deflatew");
	rz_buf_append_bytes(b, comp, (ut64)comp_len);
	free(comp);

	// Second signature pointing to real bundle
	ut64 real_sig_off = rz_buf_size(b);
	ut8 zero8[8] = { 0 };
	rz_buf_append_bytes(b, zero8, 8);
	rz_buf_append_bytes(b, BUNDLE_SIG, 32);

	ut64 real_hdr = rz_buf_size(b);
	rz_write_le32(u4, 6);
	rz_buf_append_bytes(b, u4, 4);
	rz_write_le32(u4, 0);
	rz_buf_append_bytes(b, u4, 4);
	rz_write_le32(u4, 7); // 7 entries
	rz_buf_append_bytes(b, u4, 4);
	append_7bit_str(b, "real");
	rz_buf_append_bytes(b, meta40, 40);

	// 0: subdirectory path (POSIX)
	rz_write_le64(u8, p_data);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 2);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 0);
	rz_buf_append_bytes(b, u8, 8);
	rz_buf_append_bytes(b, &t1, 1);
	append_7bit_str(b, "fr/App.resources.dll");

	// 1: subdirectory path (Windows) + ./
	rz_write_le64(u8, p_data);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 2);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 0);
	rz_buf_append_bytes(b, u8, 8);
	rz_buf_append_bytes(b, &t1, 1);
	append_7bit_str(b, ".\\runtimes\\win-x64\\foo.dll");

	// 2: traversal path (must be rejected)
	rz_write_le64(u8, p_data);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 2);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 0);
	rz_buf_append_bytes(b, u8, 8);
	rz_buf_append_bytes(b, &t1, 1);
	append_7bit_str(b, "../../evil.dll");

	// 3: valid zero-length raw-deflate entry
	rz_write_le64(u8, p_empty_deflate);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 0);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 2);
	rz_buf_append_bytes(b, u8, 8);
	rz_buf_append_bytes(b, &t1, 1);
	append_7bit_str(b, "empty.bin");

	// 4: inflated size mismatch (declared 1, actual 16) -> rejected
	rz_write_le64(u8, p_mismatch);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 1);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, (ut64)comp_len);
	rz_buf_append_bytes(b, u8, 8);
	rz_buf_append_bytes(b, &t1, 1);
	append_7bit_str(b, "mismatch.bin");

	// 5: dot-only path (rejected)
	rz_write_le64(u8, p_data);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 2);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 0);
	rz_buf_append_bytes(b, u8, 8);
	rz_buf_append_bytes(b, &t1, 1);
	append_7bit_str(b, ".");

	// 6: colon in name sanitized
	rz_write_le64(u8, p_data);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 2);
	rz_buf_append_bytes(b, u8, 8);
	rz_write_le64(u8, 0);
	rz_buf_append_bytes(b, u8, 8);
	rz_buf_append_bytes(b, &t1, 1);
	append_7bit_str(b, "C:/dir/a:b.dll");

	rz_write_le64(u8, real_hdr);
	rz_buf_write_at(b, real_sig_off, u8, 8);

	mu_assert_true(xtr->check_buffer(b), "scanner skips decoy and finds valid bundle");
	RzList *all = xtr->extractall_from_buffer(bin, b);
	mu_assert_notnull(all, "extractall on edge-case bundle");
	mu_assert_eq(rz_list_length(all), 4, "4 valid entries extracted");

	RzBinXtrData *e0 = rz_list_get_n(all, 0);
	RzBinXtrData *e1 = rz_list_get_n(all, 1);
	RzBinXtrData *e2 = rz_list_get_n(all, 2);
	RzBinXtrData *e3 = rz_list_get_n(all, 3);
	mu_assert_streq(e0->metadata->libname, "fr_App.resources.dll", "POSIX sep flattened");
	mu_assert_streq(e1->metadata->libname, "runtimes_win-x64_foo.dll", "Windows sep & ./ flattened");
	mu_assert_streq(e2->metadata->libname, "empty.bin", "zero-len compressed entry kept");
	mu_assert_eq(rz_buf_size(e2->buf), 0, "zero-len compressed entry size 0");
	mu_assert_eq(e2->offset, 0, "zero-len compressed entry offset 0");
	mu_assert_streq(e3->metadata->libname, "C__dir_a_b.dll", "colon sanitized");

	rz_list_free(all);
	rz_buf_free(b);

	// Overflowing 5th-byte LEB128 (80 80 80 80 10) in bundle_id must fail
	RzBuffer *ovf = rz_buf_new_with_bytes(NULL, 0);
	rz_buf_append_bytes(ovf, zero8, 8);
	rz_buf_append_bytes(ovf, BUNDLE_SIG, 32);
	ut64 ovf_hdr = rz_buf_size(ovf);
	rz_write_le32(u4, 1);
	rz_buf_append_bytes(ovf, u4, 4);
	rz_write_le32(u4, 0);
	rz_buf_append_bytes(ovf, u4, 4);
	rz_write_le32(u4, 1);
	rz_buf_append_bytes(ovf, u4, 4);
	const ut8 bad_leb[5] = { 0x80, 0x80, 0x80, 0x80, 0x10 };
	rz_buf_append_bytes(ovf, bad_leb, 5);
	// Minimal valid v1 entry right after
	rz_write_le64(u8, 0);
	rz_buf_append_bytes(ovf, u8, 8);
	rz_write_le64(u8, 1);
	rz_buf_append_bytes(ovf, u8, 8);
	rz_buf_append_bytes(ovf, &t1, 1);
	append_7bit_str(ovf, "a.dll");
	rz_write_le64(u8, ovf_hdr);
	rz_buf_write_at(ovf, 0, u8, 8);
	mu_assert_false(xtr->check_buffer(ovf), "overflowing 5th-byte LEB128 rejected");
	rz_buf_free(ovf);

	rz_bin_free(bin);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_dotnet_apphost_xtr_plugin);
	mu_run_test(test_dotnet_apphost_oneshot_isolation);
	mu_run_test(test_dotnet_apphost_edge_cases);
	return tests_passed != tests_run;
}

mu_main(all_tests)
