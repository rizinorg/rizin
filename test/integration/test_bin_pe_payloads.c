// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "../unit/minunit.h"

#define PE_DOS_LFANEW_OFF       0x3c
#define PE_OPT_HDR_OFF_FROM_NT  24
#define PE_DD_OFF_PE32          96
#define PE_DD_SECURITY_INDEX    4
#define PE_DD_ENTRY_SIZE        8
#define PE_RSRC_ICON_PADDR      0x400
#define PE_RSRC_ICON_SIZE       5672
#define TEST_PAD_LEN            16
#define TEST_PE_BAD_LFANEW      0x40
#define TEST_PE_MINI_LEN        0x80
#define TEST_ELF_MINI_LEN       64
#define TEST_MACHO_MINI_LEN     64
#define TEST_ZIP_LFH_LEN        40
#define TEST_ZIP_EOCD_LEN       22
#define TEST_GZIP_LEN           24
#define TEST_ZSTD_LEN           32
#define TEST_7Z_LEN             48
#define TEST_RAR_LEN            32
#define TEST_CAB_LEN            48
#define TEST_XZ_LEN             32
#define TEST_BZIP2_LEN          24
#define TEST_INNO_PAD_LEN       8
#define TEST_NSIS_PAD_LEN       12
#define TEST_MAX_ENTROPY        8.0
#define TEST_PE_OPT_HDR_SIZE    224
#define TEST_PE_BAD_OPT_MAGIC   0x9999
#define TEST_ZIP_BAD_VER        200
#define TEST_ZIP_BAD_METHOD     77
#define TEST_ZIP_METHOD_DEFLATE 8
#define TEST_GZIP_BAD_XFL       9
#define TEST_GZIP_BAD_OS        99
#define TEST_MACHO_BAD_FTYPE    99
#define TEST_MACHO_BAD_NFAT     20
#define TEST_MACHO_CPU_X86      7
#define TEST_TRUNC_MACHO64_LEN  28
#define TEST_TRUNC_ZIP_LFH_LEN  24
#define TEST_TRUNC_GZIP_LEN     12
#define TEST_TRUNC_CAB_LEN      20
#define TEST_TRUNC_BZIP2_LEN    10
#define TEST_TRUNC_ELF_LEN      16
#define TEST_TINY_OVERLAY_LEN   3
#define TEST_BOGUS_BLOCKS       20
#define TEST_PE_HUGE_LFANEW     0x20000
#define TEST_PE_OVF_LFANEW      0x70
#define TEST_ZIP_OVF_FNAME_LEN  200
#define TEST_ZIP_HUGE_FNAME_LEN 5000
#define TEST_CAB_TOO_SMALL      10
#define TEST_MACHO_BAD_CPU      0x99
#define TEST_GZIP_XFL_FAST      4
#define TEST_GZIP_OS_UNKNOWN    255

static RzBinFile *open_pe_bytes(RzBin *bin, const ut8 *data, size_t len, const char *name) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, len);
	if (!buf) {
		return NULL;
	}
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, UT64_MAX, 0, false);
	opt.filename = name;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

static char *get_structured_json(RzBinFile *bf) {
	const RzStructuredData *sd = rz_bin_object_get_structured_data(bf->o);
	return sd ? rz_structured_data_to_json(sd) : NULL;
}

static const RzJson *get_payloads_array(const RzJson *root, const char *pe_key) {
	const RzJson *pe = rz_json_get(root, pe_key);
	if (!pe) {
		return NULL;
	}
	return rz_json_get(pe, "EMBEDDED_PAYLOADS");
}

static ut8 *concat_bytes(const ut8 *a, size_t a_len, const ut8 *b, size_t b_len, size_t *out_len) {
	ut8 *buf = malloc(a_len + b_len);
	if (!buf) {
		return NULL;
	}
	memcpy(buf, a, a_len);
	memcpy(buf + a_len, b, b_len);
	*out_len = a_len + b_len;
	return buf;
}

static bool assert_single_overlay_payload(const ut8 *base_pe, size_t base_len, const char *pe_key,
	const ut8 *payload, size_t payload_len, ut64 extra_offset,
	const char *exp_source, const char *exp_format) {
	size_t full_len = 0;
	ut8 *full = concat_bytes(base_pe, base_len, payload, payload_len, &full_len);
	mu_assert_notnull(full, "concat base PE + payload");

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinFile *bf = open_pe_bytes(bin, full, full_len, "overlay_test.exe");
	mu_assert_notnull(bf, "open PE with overlay payload");

	char *json_str = get_structured_json(bf);
	mu_assert_notnull(json_str, "structured data json");
	RzJson *root = rz_json_parse(json_str);
	mu_assert_notnull(root, "parse json");

	const RzJson *arr = get_payloads_array(root, pe_key);
	mu_assert_notnull(arr, "EMBEDDED_PAYLOADS present");
	mu_assert_eq(arr->children.count, 1, "exactly 1 embedded payload");

	const RzJson *item = arr->children.first;
	mu_assert_notnull(item, "payload entry");
	const RzJson *j_src = rz_json_get(item, "Source");
	const RzJson *j_fmt = rz_json_get(item, "Format");
	const RzJson *j_off = rz_json_get(item, "Offset");
	const RzJson *j_sz = rz_json_get(item, "Size");
	const RzJson *j_ent = rz_json_get(item, "Entropy");
	mu_assert_notnull(j_src, "Source field");
	mu_assert_notnull(j_fmt, "Format field");
	mu_assert_notnull(j_off, "Offset field");
	mu_assert_notnull(j_sz, "Size field");
	mu_assert_notnull(j_ent, "Entropy field");

	mu_assert_streq(j_src->str_value, exp_source, "payload Source");
	mu_assert_streq(j_fmt->str_value, exp_format, "payload Format");
	mu_assert_eq(j_off->num.u_value, base_len + extra_offset, "payload Offset");
	mu_assert_eq(j_sz->num.u_value, payload_len - extra_offset, "payload Size");
	mu_assert_true(j_ent->num.dbl_value >= 0.0 && j_ent->num.dbl_value <= TEST_MAX_ENTROPY,
		"payload Entropy in [0, 8]");

	// Verify exact byte carving from bf->buf at reported Offset/Size
	ut8 carved_head[TEST_PAD_LEN];
	size_t check_len = RZ_MIN(sizeof(carved_head), payload_len - extra_offset);
	ut64 carve_off = j_off->num.u_value;
	mu_assert_true(rz_buf_read_offset(bf->buf, &carve_off, carved_head, check_len), "carve payload head");
	mu_assert_memeq(carved_head, payload + extra_offset, check_len, "carved bytes match payload");

	rz_json_free(root);
	free(json_str);
	rz_bin_free(bin);
	free(full);
	mu_end;
}

static bool test_pe_overlay_real_executables_and_archives(void) {
	size_t pe32_len = 0;
	ut8 *pe32 = (ut8 *)rz_file_slurp("bins/pe/single_import.exe", &pe32_len);
	mu_assert_notnull(pe32, "slurp PE32 host");

	size_t pe64_len = 0;
	ut8 *pe64 = (ut8 *)rz_file_slurp("bins/pe/tls64.exe", &pe64_len);
	mu_assert_notnull(pe64, "slurp PE64 host");

	const struct {
		const char *fixture;
		const char *exp_format;
		bool use_pe64_host;
	} cases[] = {
		{ "bins/pe/resource.exe", "pe32", false },
		{ "bins/pe/tls64.exe", "pe64", true },
		{ "bins/elf/ioli/crackme0x00", "elf", false },
		{ "bins/mach0/a.out", "macho", false },
		{ "bins/mach0/calculate-macos-x86_64", "macho", false },
		{ "bins/mach0/calculate-macos-fat-i386-x86_64", "macho", false },
		{ "bins/zip/standard.zip", "zip", false },
		{ "bins/pdb/basic32.pd_", "cab", false },
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		size_t pay_len = 0;
		ut8 *pay = (ut8 *)rz_file_slurp(cases[i].fixture, &pay_len);
		mu_assert_notnull(pay, "slurp payload fixture");
		bool ok = assert_single_overlay_payload(
			cases[i].use_pe64_host ? pe64 : pe32,
			cases[i].use_pe64_host ? pe64_len : pe32_len,
			cases[i].use_pe64_host ? "pe64" : "pe32",
			pay, pay_len, 0, "overlay", cases[i].exp_format);
		free(pay);
		mu_assert_true(ok, "real fixture overlay detection");
	}

	free(pe32);
	free(pe64);
	mu_end;
}

static bool test_pe_overlay_compressed_and_installer_formats(void) {
	size_t pe32_len = 0;
	ut8 *pe32 = (ut8 *)rz_file_slurp("bins/pe/single_import.exe", &pe32_len);
	mu_assert_notnull(pe32, "slurp PE32 host");

	// Empty ZIP EOCD
	ut8 zip_eocd[TEST_ZIP_EOCD_LEN] = { 'P', 'K', 0x05, 0x06 };
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       zip_eocd, sizeof(zip_eocd), 0, "overlay", "zip"),
		"empty zip EOCD");

	// GZIP stream (xfl=2, os=3 and xfl=4, os=255)
	ut8 gzip_buf[TEST_GZIP_LEN] = { 0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x02, 0x03 };
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       gzip_buf, sizeof(gzip_buf), 0, "overlay", "gzip"),
		"gzip overlay");
	ut8 gzip_fast[TEST_GZIP_LEN] = {
		0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, TEST_GZIP_XFL_FAST, TEST_GZIP_OS_UNKNOWN
	};
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       gzip_fast, sizeof(gzip_fast), 0, "overlay", "gzip"),
		"gzip fast/unknown-os overlay");

	// ELF64 big-endian header
	ut8 elf64_be[TEST_ELF_MINI_LEN] = { 0x7f, 'E', 'L', 'F', 2, 2, 1 };
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       elf64_be, sizeof(elf64_be), 0, "overlay", "elf"),
		"elf64 BE overlay");

	// Zstd frame
	ut8 zstd_buf[TEST_ZSTD_LEN] = { 0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0x11, 0x00 };
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       zstd_buf, sizeof(zstd_buf), 0, "overlay", "zstd"),
		"zstd overlay");

	// 7-Zip signature header
	ut8 sz_buf[TEST_7Z_LEN] = { '7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04 };
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       sz_buf, sizeof(sz_buf), 0, "overlay", "7z"),
		"7z overlay");

	// RAR4
	ut8 rar4_buf[TEST_RAR_LEN] = { 'R', 'a', 'r', '!', 0x1a, 0x07, 0x00 };
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       rar4_buf, sizeof(rar4_buf), 0, "overlay", "rar4"),
		"rar4 overlay");

	// RAR5
	ut8 rar5_buf[TEST_RAR_LEN] = { 'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00 };
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       rar5_buf, sizeof(rar5_buf), 0, "overlay", "rar5"),
		"rar5 overlay");

	// XZ
	ut8 xz_buf[TEST_XZ_LEN] = { 0xfd, '7', 'z', 'X', 'Z', 0x00 };
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       xz_buf, sizeof(xz_buf), 0, "overlay", "xz"),
		"xz overlay");

	// BZip2
	ut8 bz2_buf[TEST_BZIP2_LEN] = { 'B', 'Z', 'h', '9', 0x31, 0x41, 0x59, 0x26, 0x53, 0x59 };
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       bz2_buf, sizeof(bz2_buf), 0, "overlay", "bzip2"),
		"bzip2 overlay");

	// Inno Setup marker after leading stub bytes
	const char inno_sig[] = "Inno Setup Setup Data (6.0.0)";
	ut8 inno_buf[TEST_INNO_PAD_LEN + sizeof(inno_sig)] = { 0 };
	memcpy(inno_buf + TEST_INNO_PAD_LEN, inno_sig, sizeof(inno_sig) - 1);
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       inno_buf, sizeof(inno_buf), TEST_INNO_PAD_LEN, "overlay", "inno"),
		"inno overlay");

	// NSIS marker after leading padding
	const ut8 nsis_sig[] = {
		0xef, 0xbe, 0xad, 0xde, 'N', 'u', 'l', 'l', 's', 'o', 'f', 't', 'I', 'n', 's', 't'
	};
	ut8 nsis_buf[TEST_NSIS_PAD_LEN + sizeof(nsis_sig) + TEST_PAD_LEN] = { 0 };
	memcpy(nsis_buf + TEST_NSIS_PAD_LEN, nsis_sig, sizeof(nsis_sig));
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       nsis_buf, sizeof(nsis_buf), TEST_NSIS_PAD_LEN, "overlay", "nsis"),
		"nsis overlay");

	// Big-endian Mach-O 32 and 64 + Little-endian Fat Mach-O
	ut8 macho_be32[TEST_MACHO_MINI_LEN] = { 0 };
	rz_write_be32(macho_be32, 0xfeedfaceU);
	rz_write_be32(macho_be32 + 12, 2); // MH_EXECUTE
	rz_write_be32(macho_be32 + 16, 4); // ncmds
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       macho_be32, sizeof(macho_be32), 0, "overlay", "macho"),
		"macho BE32 overlay");

	ut8 macho_be64[TEST_MACHO_MINI_LEN] = { 0 };
	rz_write_be32(macho_be64, 0xfeedfacfU);
	rz_write_be32(macho_be64 + 12, 2);
	rz_write_be32(macho_be64 + 16, 4);
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       macho_be64, sizeof(macho_be64), 0, "overlay", "macho"),
		"macho BE64 overlay");

	ut8 macho_le32[TEST_MACHO_MINI_LEN] = { 0 };
	rz_write_be32(macho_le32, 0xcefaedfeU);
	rz_write_le32(macho_le32 + 12, 2);
	rz_write_le32(macho_le32 + 16, 4);
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       macho_le32, sizeof(macho_le32), 0, "overlay", "macho"),
		"macho LE32 overlay");

	ut8 macho_fat_le[TEST_MACHO_MINI_LEN] = { 0 };
	rz_write_be32(macho_fat_le, 0xbebafecaU);
	rz_write_le32(macho_fat_le + 4, 1); // nfat_arch
	rz_write_le32(macho_fat_le + 8, 7); // CPU_TYPE_X86
	mu_assert_true(assert_single_overlay_payload(pe32, pe32_len, "pe32",
			       macho_fat_le, sizeof(macho_fat_le), 0, "overlay", "macho"),
		"macho LE fat overlay");

	free(pe32);
	mu_end;
}

static bool test_pe_rsrc_and_clr_resource_payloads(void) {
	// 1. Patch ICON resource at 0x400 in bins/pe/resource_icon.exe with real ZIP
	size_t rsrc_pe_len = 0;
	ut8 *rsrc_pe = (ut8 *)rz_file_slurp("bins/pe/resource_icon.exe", &rsrc_pe_len);
	mu_assert_notnull(rsrc_pe, "slurp resource_icon.exe");
	size_t zip_len = 0;
	ut8 *zip_data = (ut8 *)rz_file_slurp("bins/zip/standard.zip", &zip_len);
	mu_assert_notnull(zip_data, "slurp standard.zip");
	mu_assert_true(zip_len <= PE_RSRC_ICON_SIZE && PE_RSRC_ICON_PADDR + zip_len <= rsrc_pe_len,
		"zip fits in ICON resource");
	memcpy(rsrc_pe + PE_RSRC_ICON_PADDR, zip_data, zip_len);

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinFile *bf = open_pe_bytes(bin, rsrc_pe, rsrc_pe_len, "rsrc_zip.exe");
	mu_assert_notnull(bf, "open patched resource_icon.exe");

	char *json_str = get_structured_json(bf);
	mu_assert_notnull(json_str, "structured json");
	RzJson *root = rz_json_parse(json_str);
	mu_assert_notnull(root, "parse json");
	const RzJson *arr = get_payloads_array(root, "pe32");
	mu_assert_notnull(arr, "EMBEDDED_PAYLOADS present for resource");
	mu_assert_eq(arr->children.count, 1, "1 resource payload");
	const RzJson *item = arr->children.first;
	mu_assert_streq(rz_json_get(item, "Source")->str_value, "resource:ICON/1576", "resource source");
	mu_assert_streq(rz_json_get(item, "Format")->str_value, "zip", "resource format");
	mu_assert_eq(rz_json_get(item, "Offset")->num.u_value, PE_RSRC_ICON_PADDR, "resource offset");
	mu_assert_eq(rz_json_get(item, "Size")->num.u_value, PE_RSRC_ICON_SIZE, "resource size");

	rz_json_free(root);
	free(json_str);
	rz_bin_free(bin);
	free(rsrc_pe);
	free(zip_data);

	// 2. Patch CLR manifest resource in bins/pe/ch22.exe with Zstd frame
	size_t clr_pe_len = 0;
	ut8 *clr_pe = (ut8 *)rz_file_slurp("bins/pe/ch22.exe", &clr_pe_len);
	mu_assert_notnull(clr_pe, "slurp ch22.exe");

	bin = rz_bin_new();
	bf = open_pe_bytes(bin, clr_pe, clr_pe_len, "ch22.exe");
	mu_assert_notnull(bf, "open ch22.exe");
	json_str = get_structured_json(bf);
	mu_assert_null(strstr(json_str, "EMBEDDED_PAYLOADS"), "clean ch22.exe has no payloads");
	free(json_str);

	const RzPVector *resources = rz_bin_object_get_resources(bf->o);
	mu_assert_notnull(resources, "ch22 resources");
	ut64 clr_paddr = 0;
	ut64 clr_size = 0;
	char *clr_name = NULL;
	void **it;
	rz_pvector_foreach (resources, it) {
		const RzBinResource *r = *it;
		if (r->type && RZ_STR_EQ(r->type, "CLR_MANIFEST") && r->size >= TEST_ZSTD_LEN) {
			clr_paddr = r->paddr;
			clr_size = r->size;
			clr_name = rz_str_dup(r->name);
			break;
		}
	}
	rz_bin_free(bin);
	mu_assert_true(clr_paddr > 0 && clr_paddr + TEST_ZSTD_LEN <= clr_pe_len, "found CLR resource");

	const ut8 zstd_hdr[] = { 0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0x11, 0x00 };
	memcpy(clr_pe + clr_paddr, zstd_hdr, sizeof(zstd_hdr));

	bin = rz_bin_new();
	bf = open_pe_bytes(bin, clr_pe, clr_pe_len, "dotnet20_zstd.exe");
	mu_assert_notnull(bf, "open patched dotnet20.exe");
	json_str = get_structured_json(bf);
	root = rz_json_parse(json_str);
	arr = get_payloads_array(root, "pe32");
	mu_assert_notnull(arr, "CLR embedded payload detected");
	mu_assert_eq(arr->children.count, 1, "1 CLR payload");
	item = arr->children.first;
	char *exp_clr_src = rz_str_newf("clr_resource:%s", clr_name);
	mu_assert_streq(rz_json_get(item, "Source")->str_value, exp_clr_src, "CLR resource source");
	mu_assert_streq(rz_json_get(item, "Format")->str_value, "zstd", "CLR resource format");
	mu_assert_eq(rz_json_get(item, "Offset")->num.u_value, clr_paddr, "CLR resource offset");
	mu_assert_eq(rz_json_get(item, "Size")->num.u_value, clr_size, "CLR resource size");

	free(exp_clr_src);
	free(clr_name);
	rz_json_free(root);
	free(json_str);
	rz_bin_free(bin);
	free(clr_pe);
	mu_end;
}

static bool test_pe_authenticode_skip_and_pre_post_cert(void) {
	size_t auth_len = 0;
	ut8 *auth_pe = (ut8 *)rz_file_slurp("bins/pe/authentihash.exe", &auth_len);
	mu_assert_notnull(auth_pe, "slurp authentihash.exe");

	// 1. Unmodified signed PE: Authenticode PKCS#7 is skipped -> no EMBEDDED_PAYLOADS
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_pe_bytes(bin, auth_pe, auth_len, "authentihash.exe");
	mu_assert_notnull(bf, "open authentihash.exe");
	char *json_str = get_structured_json(bf);
	mu_assert_notnull(json_str, "structured json");
	mu_assert_null(strstr(json_str, "EMBEDDED_PAYLOADS"), "Authenticode-only overlay skipped");
	free(json_str);
	rz_bin_free(bin);

	// 2. Trailing ZIP appended AFTER Authenticode certificate -> overlay:post_cert
	size_t zip_len = 0;
	ut8 *zip_data = (ut8 *)rz_file_slurp("bins/zip/standard.zip", &zip_len);
	mu_assert_notnull(zip_data, "slurp standard.zip");
	mu_assert_true(assert_single_overlay_payload(auth_pe, auth_len, "pe32",
			       zip_data, zip_len, 0, "overlay:post_cert", "zip"),
		"post-cert trailing zip detected");

	// 3. Both pre-cert payload (Zstd) AND post-cert payload (ZIP) around Authenticode cert
	ut32 lfanew = rz_read_le32(auth_pe + PE_DOS_LFANEW_OFF);
	ut32 dd_sec_off = lfanew + PE_OPT_HDR_OFF_FROM_NT + PE_DD_OFF_PE32 + PE_DD_SECURITY_INDEX * PE_DD_ENTRY_SIZE;
	ut32 cert_off = rz_read_le32(auth_pe + dd_sec_off);
	ut32 cert_sz = rz_read_le32(auth_pe + dd_sec_off + sizeof(ut32));
	mu_assert_true(cert_off > 0 && (ut64)cert_off + cert_sz == auth_len, "cert fills original overlay");

	ut8 pre_zstd[TEST_ZSTD_LEN] = { 0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0x11, 0x00 };
	size_t combined_len = auth_len + sizeof(pre_zstd) + zip_len;
	ut8 *combined = malloc(combined_len);
	mu_assert_notnull(combined, "alloc combined buffer");
	memcpy(combined, auth_pe, cert_off);
	memcpy(combined + cert_off, pre_zstd, sizeof(pre_zstd));
	memcpy(combined + cert_off + sizeof(pre_zstd), auth_pe + cert_off, cert_sz);
	memcpy(combined + cert_off + sizeof(pre_zstd) + cert_sz, zip_data, zip_len);
	rz_write_le32(combined + dd_sec_off, cert_off + sizeof(pre_zstd));

	bin = rz_bin_new();
	bf = open_pe_bytes(bin, combined, combined_len, "pre_and_post_cert.exe");
	mu_assert_notnull(bf, "open pre+post cert PE");
	json_str = get_structured_json(bf);
	RzJson *root = rz_json_parse(json_str);
	const RzJson *arr = get_payloads_array(root, "pe32");
	mu_assert_notnull(arr, "EMBEDDED_PAYLOADS present");
	mu_assert_eq(arr->children.count, 2, "pre-cert and post-cert payloads both detected");

	const RzJson *first = arr->children.first;
	const RzJson *second = first->next;
	mu_assert_streq(rz_json_get(first, "Source")->str_value, "overlay", "pre-cert source");
	mu_assert_streq(rz_json_get(first, "Format")->str_value, "zstd", "pre-cert format");
	mu_assert_eq(rz_json_get(first, "Offset")->num.u_value, cert_off, "pre-cert offset");
	mu_assert_eq(rz_json_get(first, "Size")->num.u_value, sizeof(pre_zstd), "pre-cert size bounded by cert");

	mu_assert_streq(rz_json_get(second, "Source")->str_value, "overlay:post_cert", "post-cert source");
	mu_assert_streq(rz_json_get(second, "Format")->str_value, "zip", "post-cert format");
	mu_assert_eq(rz_json_get(second, "Offset")->num.u_value, cert_off + sizeof(pre_zstd) + cert_sz, "post-cert offset");
	mu_assert_eq(rz_json_get(second, "Size")->num.u_value, zip_len, "post-cert size");

	rz_json_free(root);
	free(json_str);
	rz_bin_free(bin);
	free(combined);
	free(zip_data);
	free(auth_pe);
	mu_end;
}

static bool test_pe_payload_false_positive_guards(void) {
	// 1. Clean binaries with empty/text/zero overlays have no EMBEDDED_PAYLOADS
	const char *clean_paths[] = {
		"bins/pe/single_import.exe",
		"bins/pe/tls64.exe",
		"bins/pe/appendeddata.exe",
		"bins/pe/standard.exe",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(clean_paths); i++) {
		size_t sz = 0;
		ut8 *data = (ut8 *)rz_file_slurp(clean_paths[i], &sz);
		mu_assert_notnull(data, "slurp clean PE");
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_pe_bytes(bin, data, sz, clean_paths[i]);
		mu_assert_notnull(bf, "open clean PE");
		char *json_str = get_structured_json(bf);
		mu_assert_notnull(json_str, "structured json");
		mu_assert_null(strstr(json_str, "EMBEDDED_PAYLOADS"), "clean PE has no EMBEDDED_PAYLOADS");
		free(json_str);
		rz_bin_free(bin);
		free(data);
	}

	// 2. Real Java .class (0xcafebabe) appended to PE overlay must NOT match Mach-O
	size_t pe32_len = 0;
	ut8 *pe32 = (ut8 *)rz_file_slurp("bins/pe/single_import.exe", &pe32_len);
	mu_assert_notnull(pe32, "slurp PE32");
	size_t cls_len = 0;
	ut8 *cls_data = (ut8 *)rz_file_slurp("bins/java/Hello.class", &cls_len);
	mu_assert_notnull(cls_data, "slurp Hello.class");

	size_t full_len = 0;
	ut8 *full = concat_bytes(pe32, pe32_len, cls_data, cls_len, &full_len);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_pe_bytes(bin, full, full_len, "java_overlay.exe");
	mu_assert_notnull(bf, "open PE with Java class overlay");
	char *json_str = get_structured_json(bf);
	mu_assert_null(strstr(json_str, "EMBEDDED_PAYLOADS"), "Java class not misidentified as Fat Mach-O");
	free(json_str);
	rz_bin_free(bin);
	free(full);
	free(cls_data);

	// 3. Invalid/bogus candidate headers must all be rejected
	ut8 bogus[TEST_PE_MINI_LEN * TEST_BOGUS_BLOCKS] = { 0 };
	size_t pos = 0;
	// Bogus MZ (bad e_lfanew = 0)
	bogus[pos] = 'M';
	bogus[pos + 1] = 'Z';
	pos += TEST_PE_MINI_LEN;
	// Bogus MZ with valid e_lfanew but non-PE signature
	bogus[pos] = 'M';
	bogus[pos + 1] = 'Z';
	rz_write_le32(bogus + pos + PE_DOS_LFANEW_OFF, TEST_PE_BAD_LFANEW);
	bogus[pos + TEST_PE_BAD_LFANEW] = 'N';
	bogus[pos + TEST_PE_BAD_LFANEW + 1] = 'E';
	pos += TEST_PE_MINI_LEN;
	// Bogus MZ with PE\0\0 but zero SizeOfOptionalHeader
	bogus[pos] = 'M';
	bogus[pos + 1] = 'Z';
	rz_write_le32(bogus + pos + PE_DOS_LFANEW_OFF, TEST_PE_BAD_LFANEW);
	memcpy(bogus + pos + TEST_PE_BAD_LFANEW, "PE\0\0", sizeof(ut32));
	pos += TEST_PE_MINI_LEN;
	// Bogus MZ with PE\0\0 and non-zero SizeOfOptionalHeader but unknown opt magic
	bogus[pos] = 'M';
	bogus[pos + 1] = 'Z';
	rz_write_le32(bogus + pos + PE_DOS_LFANEW_OFF, TEST_PE_BAD_LFANEW);
	memcpy(bogus + pos + TEST_PE_BAD_LFANEW, "PE\0\0", sizeof(ut32));
	rz_write_le16(bogus + pos + TEST_PE_BAD_LFANEW + PE_OPT_HDR_OFF_FROM_NT - sizeof(ut32), TEST_PE_OPT_HDR_SIZE);
	rz_write_le16(bogus + pos + TEST_PE_BAD_LFANEW + PE_OPT_HDR_OFF_FROM_NT, TEST_PE_BAD_OPT_MAGIC);
	pos += TEST_PE_MINI_LEN;
	// Bogus MZ (e_lfanew > PE_PAYLOAD_MAX_LFANEW)
	bogus[pos] = 'M';
	bogus[pos + 1] = 'Z';
	rz_write_le32(bogus + pos + PE_DOS_LFANEW_OFF, TEST_PE_HUGE_LFANEW);
	pos += TEST_PE_MINI_LEN;
	// Bogus MZ (e_lfanew + NT header overflows remaining)
	bogus[pos] = 'M';
	bogus[pos + 1] = 'Z';
	rz_write_le32(bogus + pos + PE_DOS_LFANEW_OFF, TEST_PE_OVF_LFANEW);
	pos += TEST_PE_MINI_LEN;
	// Bogus ELF (invalid class, invalid data, invalid version)
	bogus[pos] = 0x7f;
	bogus[pos + 1] = 'E';
	bogus[pos + 2] = 'L';
	bogus[pos + 3] = 'F';
	bogus[pos + 4] = TEST_GZIP_BAD_XFL;
	pos += TEST_ELF_MINI_LEN;
	bogus[pos] = 0x7f;
	bogus[pos + 1] = 'E';
	bogus[pos + 2] = 'L';
	bogus[pos + 3] = 'F';
	bogus[pos + 4] = 1;
	bogus[pos + 5] = TEST_GZIP_BAD_XFL;
	pos += TEST_ELF_MINI_LEN;
	bogus[pos] = 0x7f;
	bogus[pos + 1] = 'E';
	bogus[pos + 2] = 'L';
	bogus[pos + 3] = 'F';
	bogus[pos + 4] = 1;
	bogus[pos + 5] = 1;
	bogus[pos + 6] = TEST_GZIP_BAD_XFL;
	pos += TEST_ELF_MINI_LEN;
	// Bogus ZIP LFH (version > 100)
	bogus[pos] = 'P';
	bogus[pos + 1] = 'K';
	bogus[pos + 2] = 0x03;
	bogus[pos + 3] = 0x04;
	rz_write_le16(bogus + pos + sizeof(ut32), TEST_ZIP_BAD_VER);
	pos += TEST_ZIP_LFH_LEN;
	// Bogus ZIP LFH (invalid compression method)
	bogus[pos] = 'P';
	bogus[pos + 1] = 'K';
	bogus[pos + 2] = 0x03;
	bogus[pos + 3] = 0x04;
	rz_write_le16(bogus + pos + PE_DD_ENTRY_SIZE, TEST_ZIP_BAD_METHOD);
	pos += TEST_ZIP_LFH_LEN;
	// Bogus ZIP LFH (zero filename length, huge filename length)
	bogus[pos] = 'P';
	bogus[pos + 1] = 'K';
	bogus[pos + 2] = 0x03;
	bogus[pos + 3] = 0x04;
	rz_write_le16(bogus + pos + PE_DD_ENTRY_SIZE, TEST_ZIP_METHOD_DEFLATE);
	pos += TEST_ZIP_LFH_LEN;
	bogus[pos] = 'P';
	bogus[pos + 1] = 'K';
	bogus[pos + 2] = 0x03;
	bogus[pos + 3] = 0x04;
	rz_write_le16(bogus + pos + PE_DD_ENTRY_SIZE, TEST_ZIP_METHOD_DEFLATE);
	rz_write_le16(bogus + pos + PE_OPT_HDR_OFF_FROM_NT + sizeof(ut16), TEST_ZIP_HUGE_FNAME_LEN);
	pos += TEST_ZIP_LFH_LEN;
	// Bogus ZIP EOCD (non-zero disk, non-zero cd_disk)
	bogus[pos] = 'P';
	bogus[pos + 1] = 'K';
	bogus[pos + 2] = 0x05;
	bogus[pos + 3] = 0x06;
	rz_write_le16(bogus + pos + sizeof(ut32), 1);
	pos += TEST_ZIP_EOCD_LEN;
	bogus[pos] = 'P';
	bogus[pos + 1] = 'K';
	bogus[pos + 2] = 0x05;
	bogus[pos + 3] = 0x06;
	rz_write_le16(bogus + pos + sizeof(ut32) + sizeof(ut16), 1);
	pos += TEST_ZIP_EOCD_LEN;
	// Bogus GZIP (bad method, reserved flag bit, invalid xfl, invalid os)
	bogus[pos] = 0x1f;
	bogus[pos + 1] = 0x8b;
	bogus[pos + 2] = TEST_GZIP_BAD_XFL;
	pos += TEST_GZIP_LEN;
	bogus[pos] = 0x1f;
	bogus[pos + 1] = 0x8b;
	bogus[pos + 2] = 0x08;
	bogus[pos + 3] = 0x80;
	pos += TEST_GZIP_LEN;
	bogus[pos] = 0x1f;
	bogus[pos + 1] = 0x8b;
	bogus[pos + 2] = 0x08;
	bogus[pos + PE_DD_ENTRY_SIZE] = TEST_GZIP_BAD_XFL;
	pos += TEST_GZIP_LEN;
	bogus[pos] = 0x1f;
	bogus[pos + 1] = 0x8b;
	bogus[pos + 2] = 0x08;
	bogus[pos + PE_DD_ENTRY_SIZE + 1] = TEST_GZIP_BAD_OS;
	pos += TEST_GZIP_LEN;
	// Bogus CAB (cbCabinet too small, non-zero reserved2)
	memcpy(bogus + pos, "MSCF\0\0\0\0", PE_DD_ENTRY_SIZE);
	rz_write_le32(bogus + pos + PE_DD_ENTRY_SIZE, TEST_CAB_TOO_SMALL);
	pos += TEST_CAB_LEN;
	memcpy(bogus + pos, "MSCF\0\0\0\0", PE_DD_ENTRY_SIZE);
	rz_write_le32(bogus + pos + PE_DD_ENTRY_SIZE, TEST_CAB_LEN);
	rz_write_le32(bogus + pos + TEST_NSIS_PAD_LEN, 1);
	pos += TEST_CAB_LEN;
	// Bogus BZip2 (invalid level '0', level ':', bad block magic)
	memcpy(bogus + pos, "BZh01AY&SY", TEST_TRUNC_BZIP2_LEN);
	pos += TEST_BZIP2_LEN;
	memcpy(bogus + pos, "BZh:1AY&SY", TEST_TRUNC_BZIP2_LEN);
	pos += TEST_BZIP2_LEN;
	memcpy(bogus + pos, "BZh9XXXXXX", TEST_TRUNC_BZIP2_LEN);
	pos += TEST_BZIP2_LEN;
	// Bogus RAR prefix
	memcpy(bogus + pos, "Rar!XXXX", PE_DD_ENTRY_SIZE);
	pos += TEST_RAR_LEN;
	// Bogus Mach-O (invalid filetype, zero ncmds)
	rz_write_be32(bogus + pos, 0xfeedfaceU);
	rz_write_be32(bogus + pos + TEST_NSIS_PAD_LEN, TEST_MACHO_BAD_FTYPE);
	pos += TEST_MACHO_MINI_LEN;
	rz_write_be32(bogus + pos, 0xfeedfaceU);
	rz_write_be32(bogus + pos + TEST_NSIS_PAD_LEN, 2);
	pos += TEST_MACHO_MINI_LEN;
	// Bogus Fat Mach-O (zero nfat, zero cputype, huge cputype, nfat overflows remaining)
	rz_write_be32(bogus + pos, 0xcafebabeU);
	pos += TEST_MACHO_MINI_LEN;
	rz_write_be32(bogus + pos, 0xcafebabeU);
	rz_write_be32(bogus + pos + sizeof(ut32), 1);
	pos += TEST_MACHO_MINI_LEN;
	rz_write_be32(bogus + pos, 0xcafebabeU);
	rz_write_be32(bogus + pos + sizeof(ut32), 1);
	rz_write_be32(bogus + pos + PE_DD_ENTRY_SIZE, TEST_MACHO_BAD_CPU);
	pos += TEST_MACHO_MINI_LEN;
	rz_write_be32(bogus + pos, 0xcafebabeU);
	rz_write_be32(bogus + pos + sizeof(ut32), TEST_MACHO_BAD_NFAT);
	rz_write_be32(bogus + pos + PE_DD_ENTRY_SIZE, TEST_MACHO_CPU_X86);
	pos += TEST_MACHO_MINI_LEN;
	// Place overflowing ZIP LFH fname_len at the very end of the bogus buffer
	bogus[pos] = 'P';
	bogus[pos + 1] = 'K';
	bogus[pos + 2] = 0x03;
	bogus[pos + 3] = 0x04;
	rz_write_le16(bogus + pos + PE_DD_ENTRY_SIZE, TEST_ZIP_METHOD_DEFLATE);
	rz_write_le16(bogus + pos + PE_OPT_HDR_OFF_FROM_NT + sizeof(ut16), TEST_ZIP_OVF_FNAME_LEN);
	pos += TEST_ZIP_LFH_LEN;

	full = concat_bytes(pe32, pe32_len, bogus, pos, &full_len);
	bin = rz_bin_new();
	bf = open_pe_bytes(bin, full, full_len, "bogus_overlay.exe");
	mu_assert_notnull(bf, "open PE with bogus overlay headers");
	json_str = get_structured_json(bf);
	mu_assert_null(strstr(json_str, "EMBEDDED_PAYLOADS"), "bogus headers rejected");
	free(json_str);
	rz_bin_free(bin);
	free(full);

	// 4. Truncated candidate payloads (< format minimum size) cleanly rejected
	ut8 trunc_pe_ovf[TEST_PE_MINI_LEN] = { 'M', 'Z' };
	rz_write_le32(trunc_pe_ovf + PE_DOS_LFANEW_OFF, TEST_PE_OVF_LFANEW);
	const ut8 trunc_elf[TEST_TRUNC_ELF_LEN] = { 0x7f, 'E', 'L', 'F', 1, 1, 1 };
	const ut8 trunc_macho64[TEST_TRUNC_MACHO64_LEN] = { 0xcf, 0xfa, 0xed, 0xfe };
	const ut8 trunc_zip_lfh[TEST_TRUNC_ZIP_LFH_LEN] = { 'P', 'K', 0x03, 0x04 };
	const ut8 trunc_gzip[TEST_TRUNC_GZIP_LEN] = { 0x1f, 0x8b, 0x08 };
	const ut8 trunc_cab[TEST_TRUNC_CAB_LEN] = { 'M', 'S', 'C', 'F' };
	const ut8 trunc_bz2[TEST_TRUNC_BZIP2_LEN] = { 'B', 'Z', 'h', '9', 0x31, 0x41, 0x59, 0x26, 0x53, 0x59 };
	const ut8 tiny_overlay[TEST_TINY_OVERLAY_LEN] = { 0x28, 0xb5, 0x2f };
	const struct {
		const ut8 *data;
		size_t len;
	} trunc_cases[] = {
		{ trunc_pe_ovf, sizeof(trunc_pe_ovf) },
		{ trunc_elf, sizeof(trunc_elf) },
		{ trunc_macho64, sizeof(trunc_macho64) },
		{ trunc_zip_lfh, sizeof(trunc_zip_lfh) },
		{ trunc_gzip, sizeof(trunc_gzip) },
		{ trunc_cab, sizeof(trunc_cab) },
		{ trunc_bz2, sizeof(trunc_bz2) },
		{ tiny_overlay, sizeof(tiny_overlay) },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(trunc_cases); i++) {
		full = concat_bytes(pe32, pe32_len, trunc_cases[i].data, trunc_cases[i].len, &full_len);
		bin = rz_bin_new();
		bf = open_pe_bytes(bin, full, full_len, "trunc_overlay.exe");
		mu_assert_notnull(bf, "open PE with truncated overlay");
		json_str = get_structured_json(bf);
		mu_assert_null(strstr(json_str, "EMBEDDED_PAYLOADS"), "truncated overlay ignored");
		free(json_str);
		rz_bin_free(bin);
		free(full);
	}

	free(pe32);
	mu_end;
}

static bool test_pe_payload_chunk_boundary_straddle(void) {
	size_t pe32_len = 0;
	ut8 *pe32 = (ut8 *)rz_file_slurp("bins/pe/single_import.exe", &pe32_len);
	mu_assert_notnull(pe32, "slurp single_import.exe");

	// Place a valid ELF header at overlay offset 4094 (straddling the 4096-byte scan chunk boundary).
	const size_t pad = 4094;
	const size_t elf_len = 64;
	ut8 *overlay = calloc(1, pad + elf_len);
	mu_assert_notnull(overlay, "alloc boundary overlay");
	// Fill padding with lead-byte decoys ('M', 'P', 0x7f) to exercise the buffered magic prefilter.
	for (size_t i = 0; i < pad; i++) {
		overlay[i] = (i % 3 == 0) ? 'M' : ((i % 3 == 1) ? 'P' : 0x7f);
	}
	overlay[pad + 0] = 0x7f;
	overlay[pad + 1] = 'E';
	overlay[pad + 2] = 'L';
	overlay[pad + 3] = 'F';
	overlay[pad + 4] = 2; // ELFCLASS64
	overlay[pad + 5] = 1; // ELFDATA2LSB
	overlay[pad + 6] = 1; // EV_CURRENT

	size_t full_len = 0;
	ut8 *full = concat_bytes(pe32, pe32_len, overlay, pad + elf_len, &full_len);
	free(overlay);
	free(pe32);
	mu_assert_notnull(full, "concat boundary overlay");

	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_pe_bytes(bin, full, full_len, "boundary_overlay.exe");
	mu_assert_notnull(bf, "open boundary overlay PE");
	char *json_str = get_structured_json(bf);
	mu_assert_notnull(json_str, "structured json");
	mu_assert_notnull(strstr(json_str, "\"Format\":\"elf\""), "cross-chunk-boundary ELF magic detected");
	free(json_str);
	rz_bin_free(bin);
	free(full);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_pe_overlay_real_executables_and_archives);
	mu_run_test(test_pe_overlay_compressed_and_installer_formats);
	mu_run_test(test_pe_rsrc_and_clr_resource_payloads);
	mu_run_test(test_pe_authenticode_skip_and_pre_post_cert);
	mu_run_test(test_pe_payload_false_positive_guards);
	mu_run_test(test_pe_payload_chunk_boundary_straddle);
	return tests_passed != tests_run;
}

mu_main(all_tests)
