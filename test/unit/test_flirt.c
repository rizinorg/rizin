// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include <math.h>
#include <rz_core.h>
#include <rz_flirt.h>
#include <rz_util.h>
#include "minunit.h"

#define test_flirt_pat_run(name) mu_run_test(test_flirt_pat_##name)
#define test_flirt_pat_def(name, n_childs, string) \
	bool test_flirt_pat_##name(void) { \
		RzFlirtNode *node = NULL; \
		RzBuffer *buffer = rz_buf_new_with_string(string); \
		mu_assert_notnull(buffer, "buffer is not null (" #name ")"); \
		node = rz_sign_flirt_parse_string_pattern_from_buffer(buffer, RZ_FLIRT_NODE_OPTIMIZE_NONE, NULL); \
		mu_assert_notnull(node, "node is not null (" #name ")"); \
		mu_assert_eq(rz_list_length(node->child_list), n_childs, "node contains one child (" #name ")"); \
		rz_sign_flirt_node_free(node); \
		rz_buf_free(buffer); \
		mu_end; \
	}

test_flirt_pat_def(parse_signature, 1,
	"31C04885D2741F488D4417FF4839C77610EB1D0F1F4400004883E8014839C777 13 9867 0033 :0000 Curl_memrchr \n"
	"---\n");

test_flirt_pat_def(parse_comment, 0,
	"#some comment here\n"
	"---\n");

test_flirt_pat_def(parse_trailer, 1,
	"4154554889FD534889F3C60700E8........C6441DFF004189C485C07515BE2E 07 FAEE 003B :0000 Curl_gethostname ^000E gethostname ^0027 strchr ........4885C07403C600004489E05B5D415CC3\n"
	"---\n");

test_flirt_pat_def(parse_large_function, 1,
	"3c14a918d430e77901b6ed5ffc95ba75102562772b73fb79c65537a5765f9018 ff 3041 2989a :0000 foo\n"
	"---\n");

test_flirt_pat_def(parse_large_offset, 1,
	"3c14a918d430e77901b6ed5ffc95ba75102562772b73fb79c65537a5765f9018 ff 3041 2989a :0000 ecp_nistz256_precomputed :25100 ecp_nistz256_mul_by_2 :251a0 ecp_nistz256_div_by_2 :25280 ecp_nistz256_mul_by_3 :25380 ecp_nistz256_add :25420 ecp_nistz256_sub :254c0 ecp_nistz256_neg :25560 ecp_nistz256_ord_mul_mont :258e0 ecp_nistz256_ord_sqr_mont :26300 ecp_nistz256_to_mont :26340 ecp_nistz256_mul_mont :26640 ecp_nistz256_sqr_mont :26ce0 ecp_nistz256_from_mont :26e00 ecp_nistz256_scatter_w5 :26e60 ecp_nistz256_gather_w5 :26fc0 ecp_nistz256_scatter_w7 :27000 ecp_nistz256_gather_w7 :272a0 ecp_nistz256_avx2_gather_w7 :27580 ecp_nistz256_point_double :278c0 ecp_nistz256_point_add :28020 ecp_nistz256_point_add_affine\n"
	"---\n");

test_flirt_pat_def(parse_multiline, 5,
	"31C083FF7F77114863FF488D05........0FB6043883E008C30F1F8000000000 0D 8C27 0149 :0000 Curl_isspace :0020 Curl_isdigit :0040 Curl_isalnum :0060 Curl_isxdigit :0080 Curl_isgraph :00B0 Curl_isprint :00D0 Curl_isalpha :00F0 Curl_isupper :0110 Curl_islower :0130 Curl_iscntrl ........0FB6043883E004C30F1F800000000031C083FF7F77114863FF488D05........0FB6043883E007C30F1F800000000031C083FF7F77114863FF488D05........0FB6043883E044C30F1F800000000083FF7F771B83FF2074164863FF488D05........0FB6043883E05FC30F1F400031C0C366662E0F1F840000000000669031C083FF7F77114863FF488D05........0FB6043883E05FC30F1F800000000031C083FF7F77114863FF488D05........0FB6043883E003C30F1F800000000031C083FF7F77114863FF488D05........0FB6043883E001C30F1F800000000031C083FF7F77114863FF488D05........0FB6043883E002C30F1F800000000031C083FF7F77114863FF488D05........0FB6043883E020C3\n"
	"0FB707C366662E0F1F840000000000908B07C366662E0F1F8400000000006690 08 DB34 0028 :0000 Curl_read16_le :0010 Curl_read32_le :0020 Curl_read16_be \n"
	"41564531F641554989FD41545589F5534889D30F1F4400004889DA89EE4C89EF 01 3E9B 006C :0000 Curl_get_line ^0021 fgets ^0031 strlen ........4989C44885C074334889C7E8........4885C0740841807C04FF0A740E41BE01000000EBCE660F1F4400004584F6740B4531F6EBBE660F1F4400005B4C89E05D415C415D415EC3\n"
	"4154554889FD534889F3C60700E8........C6441DFF004189C485C07515BE2E 07 FAEE 003B :0000 Curl_gethostname ^000E gethostname ^0027 strchr ........4885C07403C600004489E05B5D415CC3\n"
	"31C04885D2741F488D4417FF4839C77610EB1D0F1F4400004883E8014839C777 13 9867 0033 :0000 Curl_memrchr \n"
	"---\n");

bool test_flirt_pat_unsorted_local_offsets_sig_roundtrip(void) {
	const char *pat =
		"554889E5909090909090909090909090909090909090909090909090909090C3 00 0000 0050 "
		":0000@ first_loc :0030@ late_loc :0020 pub_mid :0020 pub_mid_alias :0040 pub_end\n"
		"---\n";
	RzBuffer *pat_buf = rz_buf_new_with_string(pat);
	mu_assert_notnull(pat_buf, "pat_buf");
	RzFlirtNode *node = rz_sign_flirt_parse_string_pattern_from_buffer(pat_buf, RZ_FLIRT_NODE_OPTIMIZE_NONE, NULL);
	mu_assert_notnull(node, "parsed pat node");

	RzFlirtNode *child = rz_list_first_val(node->child_list);
	mu_assert_notnull(child, "child node");
	RzFlirtModule *mod = rz_list_first_val(child->module_list);
	mu_assert_notnull(mod, "module");
	mu_assert_eq(rz_list_length(mod->public_functions), 5, "5 symbols parsed");

	const ut32 expected_offsets[] = { 0x00, 0x20, 0x20, 0x30, 0x40 };
	RzListIter *it;
	RzFlirtFunction *fn;
	size_t idx = 0;
	rz_list_foreach (mod->public_functions, it, fn) {
		mu_assert_eq(fn->offset, expected_offsets[idx], "pat public_functions sorted ascending");
		idx++;
	}

	/* Convert .pat -> .sig and parse back: offsets must not underflow */
	RzBuffer *sig_buf = rz_buf_new_with_bytes(NULL, 0);
	mu_assert_notnull(sig_buf, "sig_buf");
	RzFlirtCompressedOptions opts = {
		.version = 10,
		.arch = RZ_FLIRT_SIG_ARCH_386,
		.file = RZ_FLIRT_SIG_FILE_ALL,
		.os = RZ_FLIRT_SIG_OS_ALL,
		.app = RZ_FLIRT_SIG_APP_ALL,
		.deflate = false,
		.libname = "test_unsorted",
	};
	mu_assert_true(rz_sign_flirt_write_compressed_pattern_to_buffer(node, sig_buf, &opts), "write sig");
	rz_buf_seek(sig_buf, 0, RZ_BUF_SET);

	RzFlirtNode *sig_node = rz_sign_flirt_parse_compressed_pattern_from_buffer(sig_buf, RZ_FLIRT_SIG_ARCH_386, NULL);
	mu_assert_notnull(sig_node, "parsed sig node");
	RzFlirtNode *sig_child = rz_list_first_val(sig_node->child_list);
	mu_assert_notnull(sig_child, "sig child");
	RzFlirtModule *sig_mod = rz_list_first_val(sig_child->module_list);
	mu_assert_notnull(sig_mod, "sig module");
	mu_assert_eq(rz_list_length(sig_mod->public_functions), 5, "5 symbols round-tripped");
	idx = 0;
	rz_list_foreach (sig_mod->public_functions, it, fn) {
		mu_assert_eq(fn->offset, expected_offsets[idx], "sig round-trip offset preserved");
		idx++;
	}

	rz_sign_flirt_node_free(sig_node);
	rz_buf_free(sig_buf);
	rz_sign_flirt_node_free(node);
	rz_buf_free(pat_buf);
	mu_end;
}

bool test_flirt_pat_unsorted_local_apply_no_delete(void) {
	/* 0x00..0x20: prelude + ret, 0x20: pub_mid, 0x30: late_loc, 0x40: pub_end, 0x50: boundary, 0x60: outside_fcn */
	ut8 code[0x80];
	memset(code, 0x90, sizeof(code));
	code[0] = 0x55;
	code[1] = 0x48;
	code[2] = 0x89;
	code[3] = 0xe5;
	code[0x1f] = 0xc3;
	code[0x2f] = 0xc3;
	code[0x3f] = 0xc3;
	code[0x4f] = 0xc3;
	code[0x5f] = 0xc3;
	code[0x6f] = 0xc3;

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://128", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://128");
	rz_core_bin_load(core, "malloc://128", 0);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	mu_assert_true(rz_io_write_at(core->io, 0, code, sizeof(code)), "write code");

	const ut64 addrs[] = { 0x00, 0x20, 0x30, 0x40, 0x50, 0x60 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(addrs); i++) {
		char name[32];
		snprintf(name, sizeof(name), "fcn.%08" PFMT64x, addrs[i]);
		RzAnalysisFunction *f = rz_analysis_create_function(core->analysis, name, addrs[i], RZ_ANALYSIS_FCN_TYPE_FCN);
		RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, addrs[i], i == 0 ? 0x20 : 0x10);
		mu_assert_notnull(f, "create function");
		mu_assert_notnull(bb, "create block");
		rz_analysis_function_add_block(f, bb);
		rz_analysis_block_unref(bb);
	}

	/* Includes unsorted local (:0030@ before :0020) and symbol at module->length (:0050) */
	const char *pat =
		"554889E5909090909090909090909090909090909090909090909090909090C3 00 0000 0050 "
		":0000@ first_loc :0030@ late_loc :0020 pub_mid :0040 pub_end :0050 at_end\n"
		"---\n";
	char *tmp = rz_file_temp("rz_test_flirt_unsorted");
	mu_assert_notnull(tmp, "rz_file_temp");
	char *pat_path = rz_str_newf("%s.pat", tmp);
	free(tmp);
	mu_assert_notnull(pat_path, "pat_path");
	mu_assert_true(rz_file_dump(pat_path, (const ut8 *)pat, (int)strlen(pat), false), "dump pat");

	mu_assert_true(rz_sign_flirt_apply(core->analysis, pat_path, RZ_FLIRT_SIG_ARCH_386), "rz_sign_flirt_apply");
	rz_file_rm(pat_path);
	free(pat_path);

	/* Outside function at 0x60 must NOT be swallowed/deleted by ut32 underflow */
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x60), "function outside module preserved");
	RzAnalysisFunction *f0 = rz_analysis_get_function_at(core->analysis, 0x00);
	RzAnalysisFunction *f2 = rz_analysis_get_function_at(core->analysis, 0x20);
	RzAnalysisFunction *f4 = rz_analysis_get_function_at(core->analysis, 0x40);
	mu_assert_notnull(f0, "first_loc exists");
	mu_assert_streq(f0->name, "flirt.first_loc", "first_loc renamed");
	mu_assert_notnull(f2, "pub_mid exists");
	mu_assert_streq(f2->name, "flirt.pub_mid", "pub_mid renamed");
	mu_assert_notnull(f4, "pub_end exists");
	mu_assert_streq(f4->name, "flirt.pub_end", "pub_end renamed");

	rz_core_free(core);
	mu_end;
}

bool test_flirt_sig_truncated_multimodule_no_double_free(void) {
	// Three modules sharing the exact same 32-byte leading pattern:
	// two with CRC 0x1111 (differing by tail bytes / referenced functions) and one with CRC 0x2222.
	// Optimizing merges them into a single leaf node whose serialized .sig sets both
	// IDASIG_PARSE_MORE_MODULES_WITH_SAME_CRC and IDASIG_PARSE_MORE_MODULES.
	const char *pat =
		"554889E5909090909090909090909090909090909090909090909090909090C3 04 1111 0040 :0000 mod_a ^0010 ref_a AABBCCDD\n"
		"554889E5909090909090909090909090909090909090909090909090909090C3 04 1111 0040 :0000 mod_b ^0010 ref_b 11223344\n"
		"554889E5909090909090909090909090909090909090909090909090909090C3 04 2222 0040 :0000 mod_c\n"
		"---\n";
	RzBuffer *pat_buf = rz_buf_new_with_string(pat);
	mu_assert_notnull(pat_buf, "pat_buf");
	RzFlirtNode *node = rz_sign_flirt_parse_string_pattern_from_buffer(pat_buf, RZ_FLIRT_NODE_OPTIMIZE_NORMAL, NULL);
	mu_assert_notnull(node, "parsed optimized pat node");

	RzFlirtNode *leaf = rz_list_first_val(node->child_list);
	mu_assert_notnull(leaf, "leaf node");
	mu_assert_eq(rz_list_length(leaf->module_list), 3, "leaf holds all 3 modules");

	RzBuffer *sig_buf = rz_buf_new_with_bytes(NULL, 0);
	mu_assert_notnull(sig_buf, "sig_buf");
	RzFlirtCompressedOptions opts = {
		.version = 10,
		.arch = RZ_FLIRT_SIG_ARCH_386,
		.file = RZ_FLIRT_SIG_FILE_ALL,
		.os = RZ_FLIRT_SIG_OS_ALL,
		.app = RZ_FLIRT_SIG_APP_ALL,
		.deflate = false,
		.libname = "test_trunc",
	};
	mu_assert_true(rz_sign_flirt_write_compressed_pattern_to_buffer(node, sig_buf, &opts), "write sig");

	ut64 full_len = rz_buf_size(sig_buf);
	mu_assert_true(full_len > 0, "sig non-empty");
	ut8 *sig_bytes = malloc(full_len);
	mu_assert_notnull(sig_bytes, "alloc sig_bytes");
	mu_assert_eq(rz_buf_read_at(sig_buf, 0, sig_bytes, full_len), (st64)full_len, "read sig bytes");

	// Full signature parses cleanly.
	RzBuffer *full_copy = rz_buf_new_with_bytes(sig_bytes, full_len);
	mu_assert_notnull(full_copy, "full_copy");
	RzFlirtNode *parsed = rz_sign_flirt_parse_compressed_pattern_from_buffer(full_copy, RZ_FLIRT_SIG_ARCH_386, NULL);
	mu_assert_notnull(parsed, "full multi-module sig parses");
	rz_sign_flirt_node_free(parsed);
	rz_buf_free(full_copy);

	// Every truncated prefix must fail cleanly without double-free or leaks.
	for (ut64 trunc_len = 0; trunc_len < full_len; trunc_len++) {
		RzBuffer *trunc = rz_buf_new_with_bytes(sig_bytes, trunc_len);
		mu_assert_notnull(trunc, "trunc buf");
		RzFlirtNode *bad = rz_sign_flirt_parse_compressed_pattern_from_buffer(trunc, RZ_FLIRT_SIG_ARCH_386, NULL);
		mu_assert_null(bad, "truncated multi-module sig must fail cleanly");
		rz_buf_free(trunc);
	}

	free(sig_bytes);
	rz_buf_free(sig_buf);
	rz_sign_flirt_node_free(node);
	rz_buf_free(pat_buf);
	mu_end;
}

bool test_flirt_write_nondeflate_error_no_double_free(void) {
#define TEST_FLIRT_OVERSIZED_NODE_LEN 65
#define TEST_FLIRT_SIG_VERSION        10
	// A node with length > 64 triggers flirt_write_node() failure; with deflate == false,
	// body aliases the caller's buffer and must not be freed inside the writer, while
	// deflate == true allocates an internal body buffer that must be freed on error.
	RzFlirtNode *root = RZ_NEW0(RzFlirtNode);
	RzFlirtNode *child = RZ_NEW0(RzFlirtNode);
	mu_assert_notnull(root, "alloc root");
	mu_assert_notnull(child, "alloc child");
	root->child_list = rz_list_newf((RzListFree)rz_sign_flirt_node_free);
	mu_assert_notnull(root->child_list, "alloc child_list");
	child->length = TEST_FLIRT_OVERSIZED_NODE_LEN;
	child->pattern_mask = RZ_NEWS0(ut8, child->length);
	child->pattern_bytes = RZ_NEWS0(ut8, child->length);
	mu_assert_notnull(child->pattern_mask, "alloc pattern_mask");
	mu_assert_notnull(child->pattern_bytes, "alloc pattern_bytes");
	rz_list_append(root->child_list, child);

	RzBuffer *sig_buf = rz_buf_new_with_bytes(NULL, 0);
	mu_assert_notnull(sig_buf, "sig_buf");
	RzFlirtCompressedOptions opts = {
		.version = TEST_FLIRT_SIG_VERSION,
		.arch = RZ_FLIRT_SIG_ARCH_386,
		.file = RZ_FLIRT_SIG_FILE_ALL,
		.os = RZ_FLIRT_SIG_OS_ALL,
		.app = RZ_FLIRT_SIG_APP_ALL,
		.deflate = false,
		.libname = "test_err",
	};
	mu_assert_false(rz_sign_flirt_write_compressed_pattern_to_buffer(root, sig_buf, &opts),
		"oversized non-deflate node must fail cleanly");
	// Caller still owns sig_buf and frees it once without UAF/double-free.
	rz_buf_free(sig_buf);

	// Also exercise deflate == true error path so internal body buffer is freed without leaking.
	sig_buf = rz_buf_new_with_bytes(NULL, 0);
	mu_assert_notnull(sig_buf, "sig_buf deflate");
	opts.deflate = true;
	mu_assert_false(rz_sign_flirt_write_compressed_pattern_to_buffer(root, sig_buf, &opts),
		"oversized deflate node must fail cleanly");
	rz_buf_free(sig_buf);

	rz_sign_flirt_node_free(root);
#undef TEST_FLIRT_OVERSIZED_NODE_LEN
#undef TEST_FLIRT_SIG_VERSION
	mu_end;
}

static RzStrBuf logged_errors;

static void collect_errors(const char *output, const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	if (level >= RZ_LOGLVL_ERROR) {
		rz_strbuf_append(&logged_errors, output);
	}
}

bool test_flirt_apply_without_functions(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	char *tmp = rz_file_temp("rz_test_flirt_no_functions");
	mu_assert_notnull(tmp, "rz_file_temp");
	char *sig_path = rz_str_newf("%s.sig", tmp);
	free(tmp);
	mu_assert_notnull(sig_path, "sig_path");
	// Parsing this file would fail with an error of its own.
	const char *junk = "not a signature file";
	mu_assert_true(rz_file_dump(sig_path, (const ut8 *)junk, (int)strlen(junk), false), "dump sig");

	rz_strbuf_init(&logged_errors);
	rz_log_add_callback(collect_errors);
	bool applied = rz_sign_flirt_apply(core->analysis, sig_path, RZ_FLIRT_SIG_ARCH_ANY);
	rz_log_del_callback(collect_errors);
	rz_file_rm(sig_path);
	free(sig_path);

	mu_assert_false(applied, "no function to apply the signatures to");
	mu_assert_streq(rz_strbuf_get(&logged_errors),
		"ERROR: FLIRT: There are no analyzed functions. Have you run 'aa'?\n",
		"one error, and the file is not parsed");
	rz_strbuf_fini(&logged_errors);
	rz_core_free(core);
	mu_end;
}

bool test_flirt_sigdb_apply_failure(void) {
#define TEST_SIGDB_FCN_SIZE 0x20
#define TEST_X86_NOP        0x90
#define TEST_X86_RET        0xc3
	// push rbp; mov rbp, rsp
	static const ut8 prologue[] = { 0x55, 0x48, 0x89, 0xe5 };
	ut8 code[TEST_SIGDB_FCN_SIZE];
	memset(code, TEST_X86_NOP, sizeof(code));
	memcpy(code, prologue, sizeof(prologue));
	code[sizeof(code) - 1] = TEST_X86_RET;

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	char *uri = rz_str_newf("malloc://%" PFMTSZu, sizeof(code));
	mu_assert_notnull(uri, "uri");
	RzCoreFile *cf = rz_core_file_open(core, uri, RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://");
	rz_core_bin_load(core, uri, 0);
	free(uri);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	mu_assert_true(rz_io_write_at(core->io, 0, code, sizeof(code)), "write code");
	RzAnalysisFunction *f = rz_analysis_create_function(core->analysis, "fcn.00000000", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, 0, sizeof(code));
	mu_assert_notnull(f, "create function");
	mu_assert_notnull(bb, "create block");
	rz_analysis_function_add_block(f, bb);
	rz_analysis_block_unref(bb);

	// A sigdb with a file that cannot be applied and one that can.
	char *root = rz_file_temp("rz_test_sigdb");
	mu_assert_notnull(root, "rz_file_temp");
	char *elf = rz_str_newf("%s" RZ_SYS_DIR "elf", root);
	char *x86 = rz_str_newf("%s" RZ_SYS_DIR "x86", elf);
	char *dir = rz_str_newf("%s" RZ_SYS_DIR "64", x86);
	char *bad = rz_str_newf("%s" RZ_SYS_DIR "bad.sig", dir);
	char *good = rz_str_newf("%s" RZ_SYS_DIR "good.pat", dir);
	mu_assert_true(rz_sys_mkdirp(dir), "create the sigdb");
	const char *junk = "not a signature file";
	// The bytes and the length (0020) of the code above.
	const char *pat = "554889E5909090909090909090909090909090909090909090909090909090C3 00 0000 0020 :0000 sigdb_fcn\n---\n";
	mu_assert_true(rz_file_dump(bad, (const ut8 *)junk, (int)strlen(junk), false), "dump bad.sig");
	mu_assert_true(rz_file_dump(good, (const ut8 *)pat, (int)strlen(pat), false), "dump good.pat");
	rz_config_set(core->config, "flirt.sigdb.path", root);
	// Only this sigdb, whatever else is installed.
	rz_config_set_b(core->config, "flirt.sigdb.load.home", false);
	rz_config_set_b(core->config, "flirt.sigdb.load.system", false);
	rz_config_set_b(core->config, "flirt.sigdb.load.extra", false);

	int n_applied = -1;
	bool bad_applied = rz_core_analysis_sigdb_apply(core, &n_applied, "bad.sig");
	int n_bad = n_applied;
	bool both_applied = rz_core_analysis_sigdb_apply(core, &n_applied, "x86");
	int n_both = n_applied;

	rz_file_rm(good);
	rz_file_rm(bad);
	rz_file_rm(dir);
	rz_file_rm(x86);
	rz_file_rm(elf);
	rz_file_rm(root);
	free(good);
	free(bad);
	free(dir);
	free(x86);
	free(elf);
	free(root);

	mu_assert_false(bad_applied, "a signature file that cannot be applied fails");
	mu_assert_eq(n_bad, 0, "nothing applied from the bad file");
	mu_assert_false(both_applied, "one file that cannot be applied fails the whole");
	mu_assert_eq(n_both, 1, "the good file is still applied");
	RzAnalysisFunction *named = rz_analysis_get_function_at(core->analysis, 0);
	mu_assert_notnull(named, "function at 0");
	mu_assert_streq(named->name, "flirt.sigdb_fcn", "named by the good file");
	mu_assert_true(named->is_lib, "FLIRT-matched function marked is_lib");
	mu_assert_streq(named->lib_name, "good", "FLIRT-matched function records lib_name stem");
	rz_core_free(core);
#undef TEST_X86_RET
#undef TEST_X86_NOP
#undef TEST_SIGDB_FCN_SIZE
	mu_end;
}

bool test_flirt_skip_tagged_lib_function(void) {
#define TEST_LIB_FCN_SIZE 0x20
#define TEST_X86_NOP      0x90
#define TEST_X86_RET      0xc3
	static const ut8 prologue[] = { 0x55, 0x48, 0x89, 0xe5 };
	ut8 code[TEST_LIB_FCN_SIZE * 2];
	memset(code, TEST_X86_NOP, sizeof(code));
	memcpy(code, prologue, sizeof(prologue));
	code[TEST_LIB_FCN_SIZE - 1] = TEST_X86_RET;
	memcpy(code + TEST_LIB_FCN_SIZE, prologue, sizeof(prologue));
	code[sizeof(code) - 1] = TEST_X86_RET;

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	char *uri = rz_str_newf("malloc://%" PFMTSZu, sizeof(code));
	mu_assert_notnull(uri, "uri");
	RzCoreFile *cf = rz_core_file_open(core, uri, RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://");
	rz_core_bin_load(core, uri, 0);
	free(uri);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	mu_assert_true(rz_io_write_at(core->io, 0, code, sizeof(code)), "write code");

	// Primary function already tagged is_lib without flirt. prefix should be skipped
	RzAnalysisFunction *f0 = rz_analysis_create_function(core->analysis, "custom_lib_fn", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *b0 = rz_analysis_create_block(core->analysis, 0, TEST_LIB_FCN_SIZE);
	mu_assert_notnull(f0, "create f0");
	mu_assert_notnull(b0, "create b0");
	rz_analysis_function_add_block(f0, b0);
	rz_analysis_block_unref(b0);
	rz_analysis_function_set_lib(f0, true, "prior-lib");

	// Unmatched primary function at 0x20, with a pre-tagged secondary at 0x30
	RzAnalysisFunction *f1 = rz_analysis_create_function(core->analysis, "fcn.00000020", TEST_LIB_FCN_SIZE, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *b1 = rz_analysis_create_block(core->analysis, TEST_LIB_FCN_SIZE, TEST_LIB_FCN_SIZE);
	mu_assert_notnull(f1, "create f1");
	mu_assert_notnull(b1, "create b1");
	rz_analysis_function_add_block(f1, b1);
	rz_analysis_block_unref(b1);

	char *pat_path = rz_file_temp("rz_test_flirt_skip");
	mu_assert_notnull(pat_path, "temp path");
	char *pat_file = rz_str_newf("%s.pat", pat_path);
	free(pat_path);
	mu_assert_notnull(pat_file, "pat_file");
	const char *pat = "554889E5909090909090909090909090909090909090909090909090909090C3 00 0000 0020 :0000 second_match\n---\n";
	mu_assert_true(rz_file_dump(pat_file, (const ut8 *)pat, (int)strlen(pat), false), "dump pat");

	mu_assert_true(rz_sign_flirt_apply(core->analysis, pat_file, RZ_FLIRT_SIG_ARCH_ANY), "apply pat");
	rz_file_rm(pat_file);
	free(pat_file);

	// f0 must remain untouched because is_lib was already true
	mu_assert_streq(f0->name, "custom_lib_fn", "tagged is_lib function not renamed");
	mu_assert_streq(f0->lib_name, "prior-lib", "tagged is_lib function keeps original lib_name");
	// f1 must be matched and tagged
	mu_assert_streq(f1->name, "flirt.second_match", "untagged function matched");
	mu_assert_true(f1->is_lib, "matched function marked is_lib");
	mu_assert_notnull(f1->lib_name, "matched function records lib_name");

	rz_core_free(core);
#undef TEST_X86_RET
#undef TEST_X86_NOP
#undef TEST_LIB_FCN_SIZE
	mu_end;
}

bool test_flirt_skip_bulk_analysis(void) {
	// Four x86-64 functions:
	// - 0x00: fcn.00000000 (user): reads rsi (reg var), sets edi=1, calls 0x40 (flirt.callee)
	// - 0x20: flirt.lib_helper (FLIRT prefix): reads rsi (reg var), sets edi=2, calls 0x40 (flirt.callee)
	// - 0x40: flirt.callee (FLIRT, typed in typedb as `int callee(int x)`): mov eax, edi; ret
	// - 0x60: sym.foo (RZ_ANALYSIS_FCN_TYPE_SYM, is_lib=true without flirt. prefix): reads rsi, sets edi=3, calls 0x40
	// All callers keep register variable recovery (`vars`), and user callers receive typedb
	// propagation from `flirt.callee`; only ESIL type propagation (`aaft`) inside library
	// bodies (`is_lib` or `flirt.*`) is skipped when `analysis.flirt.skip=true`.
	static const ut8 user_body[] = {
		0x48,
		0x89,
		0xf0, // 0x00: mov rax, rsi
		0xbf,
		0x01,
		0x00,
		0x00,
		0x00, // 0x03: mov edi, 1
		0xe8,
		0x33,
		0x00,
		0x00,
		0x00, // 0x08: call 0x40
		0xc3, // 0x0d: ret
	};
	static const ut8 lib_body[] = {
		0x48,
		0x89,
		0xf0, // 0x20: mov rax, rsi
		0xbf,
		0x02,
		0x00,
		0x00,
		0x00, // 0x23: mov edi, 2
		0xe8,
		0x13,
		0x00,
		0x00,
		0x00, // 0x28: call 0x40
		0xc3, // 0x2d: ret
	};
	static const ut8 callee_body[] = {
		0x89,
		0xf8, // 0x40: mov eax, edi
		0xc3, // 0x42: ret
	};
	static const ut8 tagged_lib_body[] = {
		0x48,
		0x89,
		0xf0, // 0x60: mov rax, rsi
		0xbf,
		0x03,
		0x00,
		0x00,
		0x00, // 0x63: mov edi, 3
		0xe8,
		0xd3,
		0xff,
		0xff,
		0xff, // 0x68: call 0x40
		0xc3, // 0x6d: ret
	};
	ut8 code[0x80];
	memset(code, 0x90, sizeof(code));
	memcpy(code + 0x00, user_body, sizeof(user_body));
	memcpy(code + 0x20, lib_body, sizeof(lib_body));
	memcpy(code + 0x40, callee_body, sizeof(callee_body));
	memcpy(code + 0x60, tagged_lib_body, sizeof(tagged_lib_body));

	for (int skip = 1; skip >= 0; skip--) {
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "rz_core_new");
		RzCoreFile *cf = rz_core_file_open(core, "malloc://128", RZ_PERM_RWX, 0);
		mu_assert_notnull(cf, "open malloc://128");
		rz_core_bin_load(core, "malloc://128", 0);
		rz_config_set(core->config, "asm.arch", "x86");
		rz_config_set_i(core->config, "asm.bits", 64);
		rz_config_set_b(core->config, "analysis.apply.signature", false);
		if (skip) {
			mu_assert_true(rz_config_get_b(core->config, "analysis.flirt.skip"), "analysis.flirt.skip defaults true");
		}
		rz_config_set_b(core->config, "analysis.flirt.skip", skip != 0);
		mu_assert_true(rz_analysis_cc_set(core->analysis, "rax amd64(rdi, rsi)"), "set amd64 cc");
		rz_config_set(core->config, "analysis.cc", "amd64");
		mu_assert_eq(rz_core_cmd0_rzshell(core, "td \"int callee(int x);\""), RZ_CMD_STATUS_OK, "define callee prototype");
		mu_assert_true(rz_io_write_at(core->io, 0, code, sizeof(code)), "write code");

		RzAnalysisFunction *f_user = rz_analysis_create_function(core->analysis, "fcn.00000000", 0x00, RZ_ANALYSIS_FCN_TYPE_FCN);
		RzAnalysisBlock *bb_user = rz_analysis_create_block(core->analysis, 0x00, sizeof(user_body));
		mu_assert_notnull(f_user, "create user fcn");
		mu_assert_notnull(bb_user, "create user bb");
		rz_analysis_function_add_block(f_user, bb_user);
		rz_analysis_block_unref(bb_user);

		RzAnalysisFunction *f_lib = rz_analysis_create_function(core->analysis, "flirt.lib_helper", 0x20, RZ_ANALYSIS_FCN_TYPE_FCN);
		RzAnalysisBlock *bb_lib = rz_analysis_create_block(core->analysis, 0x20, sizeof(lib_body));
		mu_assert_notnull(f_lib, "create flirt fcn");
		mu_assert_notnull(bb_lib, "create flirt bb");
		rz_analysis_function_add_block(f_lib, bb_lib);
		rz_analysis_block_unref(bb_lib);

		RzAnalysisFunction *f_callee = rz_analysis_create_function(core->analysis, "flirt.callee", 0x40, RZ_ANALYSIS_FCN_TYPE_FCN);
		RzAnalysisBlock *bb_callee = rz_analysis_create_block(core->analysis, 0x40, sizeof(callee_body));
		mu_assert_notnull(f_callee, "create callee fcn");
		mu_assert_notnull(bb_callee, "create callee bb");
		rz_analysis_function_add_block(f_callee, bb_callee);
		rz_analysis_block_unref(bb_callee);

		RzAnalysisFunction *f_tagged_lib = rz_analysis_create_function(core->analysis, "sym.foo", 0x60, RZ_ANALYSIS_FCN_TYPE_SYM);
		RzAnalysisBlock *bb_tagged_lib = rz_analysis_create_block(core->analysis, 0x60, sizeof(tagged_lib_body));
		mu_assert_notnull(f_tagged_lib, "create tagged is_lib fcn");
		mu_assert_notnull(bb_tagged_lib, "create tagged is_lib bb");
		rz_analysis_function_add_block(f_tagged_lib, bb_tagged_lib);
		rz_analysis_block_unref(bb_tagged_lib);
		rz_analysis_function_set_lib(f_tagged_lib, true, "static-lib");

		mu_assert_true(rz_core_analysis_everything(core, false, NULL), "rz_core_analysis_everything");

		f_user = rz_analysis_get_function_at(core->analysis, 0x00);
		f_lib = rz_analysis_get_function_at(core->analysis, 0x20);
		f_tagged_lib = rz_analysis_get_function_at(core->analysis, 0x60);
		mu_assert_notnull(f_user, "user fcn exists");
		mu_assert_notnull(f_lib, "flirt fcn exists");
		mu_assert_notnull(f_tagged_lib, "tagged is_lib fcn exists");

		// Register variable recovery still runs on user, flirt.*, and is_lib functions
		RzList *user_regs = rz_analysis_var_list(f_user, RZ_ANALYSIS_VAR_STORAGE_REG);
		RzList *lib_regs = rz_analysis_var_list(f_lib, RZ_ANALYSIS_VAR_STORAGE_REG);
		RzList *tagged_lib_regs = rz_analysis_var_list(f_tagged_lib, RZ_ANALYSIS_VAR_STORAGE_REG);
		mu_assert_false(rz_list_empty(user_regs), "user function always gets reg vars");
		mu_assert_false(rz_list_empty(lib_regs), "flirt.* function preserves reg vars for callers");
		mu_assert_false(rz_list_empty(tagged_lib_regs), "is_lib function preserves reg vars for callers");
		rz_list_free(user_regs);
		rz_list_free(lib_regs);
		rz_list_free(tagged_lib_regs);

		// User caller always receives typedb callsite type propagation from flirt.callee;
		// internal ESIL propagation inside flirt.* and is_lib bodies is gated by analysis.flirt.skip
		RzAnalysisMetaItem *user_vt = rz_meta_get_at(core->analysis, 0x03, RZ_META_TYPE_VARTYPE, NULL);
		RzAnalysisMetaItem *lib_vt = rz_meta_get_at(core->analysis, 0x23, RZ_META_TYPE_VARTYPE, NULL);
		RzAnalysisMetaItem *tagged_lib_vt = rz_meta_get_at(core->analysis, 0x63, RZ_META_TYPE_VARTYPE, NULL);
		mu_assert_notnull(user_vt, "user caller always gets typedb arg propagation from flirt.callee");
		if (skip) {
			mu_assert_null(lib_vt, "flirt.* body skips ESIL type propagation when analysis.flirt.skip=true");
			mu_assert_null(tagged_lib_vt, "is_lib sym.foo body skips ESIL type propagation when analysis.flirt.skip=true");
		} else {
			mu_assert_notnull(lib_vt, "flirt.* body runs ESIL type propagation when analysis.flirt.skip=false");
			mu_assert_notnull(tagged_lib_vt, "is_lib sym.foo body runs ESIL type propagation when analysis.flirt.skip=false");
		}
		rz_core_free(core);
	}
	mu_end;
}

bool test_flirt_autoname_wrapper(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://64", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://64");
	rz_core_bin_load(core, "malloc://64", 0);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	RzAnalysisFunction *f_user = rz_analysis_create_function(core->analysis, "fcn.00000000", 0x00, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb_user = rz_analysis_create_block(core->analysis, 0x00, 0x10);
	mu_assert_notnull(f_user, "create user fcn");
	mu_assert_notnull(bb_user, "create user bb");
	rz_analysis_block_set_op_offset(bb_user, 0, 0);
	bb_user->ninstr = 1;
	rz_analysis_function_add_block(f_user, bb_user);
	rz_analysis_block_unref(bb_user);

	mu_assert_notnull(rz_flag_set(core->flags, "flirt.puts", 0x20, 4), "set flirt.puts flag");
	mu_assert_true(rz_analysis_xrefs_set(core->analysis, 0x00, 0x20, RZ_ANALYSIS_XREF_TYPE_CALL), "set call xref");

	char *name = rz_core_analysis_function_autoname(core, f_user);
	mu_assert_notnull(name, "autoname resolves flirt.* callee");
	mu_assert_streq(name, "sub.puts_0", "autoname formats sub.<flirt_callee>_<addr>");
	free(name);

	// Bare "flirt." flag without a symbol suffix must not produce an autoname
	rz_flag_unset_name(core->flags, "flirt.puts");
	mu_assert_notnull(rz_flag_set(core->flags, "flirt.", 0x20, 4), "set bare flirt. flag");
	name = rz_core_analysis_function_autoname(core, f_user);
	mu_assert_null(name, "bare flirt. flag does not produce an autoname");
	free(name);

	rz_core_free(core);
	mu_end;
}

int all_tests() {
	test_flirt_pat_run(parse_signature);
	test_flirt_pat_run(parse_comment);
	test_flirt_pat_run(parse_trailer);
	test_flirt_pat_run(parse_large_function);
	test_flirt_pat_run(parse_large_offset);
	test_flirt_pat_run(parse_multiline);
	mu_run_test(test_flirt_pat_unsorted_local_offsets_sig_roundtrip);
	mu_run_test(test_flirt_pat_unsorted_local_apply_no_delete);
	mu_run_test(test_flirt_sig_truncated_multimodule_no_double_free);
	mu_run_test(test_flirt_write_nondeflate_error_no_double_free);
	mu_run_test(test_flirt_apply_without_functions);
	mu_run_test(test_flirt_sigdb_apply_failure);
	mu_run_test(test_flirt_skip_tagged_lib_function);
	mu_run_test(test_flirt_skip_bulk_analysis);
	mu_run_test(test_flirt_autoname_wrapper);
	return tests_passed != tests_run;
}

mu_main(all_tests)
