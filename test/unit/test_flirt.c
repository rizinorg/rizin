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

bool test_flirt_sigdb_entry_matches(void) {
	// Declarative language filtering (including c++/cxx alias and unknown handling)
	RzSigDBEntry cpp = {
		.base_name = "ubuntu-libc++-15.sig",
		.meta = {
			.has_meta = true,
			.lang = "c++,rust",
			.os = "linux",
		},
	};
	RzSigDBTarget t_c_linux = { .lang = "c", .os = "linux" };
	RzSigDBTarget t_unk_linux = { .lang = NULL, .os = "linux" };
	RzSigDBTarget t_cxx_linux = { .lang = "c++", .os = "linux" };
	RzSigDBTarget t_cxx_alias = { .lang = "cxx", .os = "linux" };
	RzSigDBTarget t_msvc_linux = { .lang = "msvc", .os = "linux" };
	RzSigDBTarget t_rust_linux = { .lang = "rust", .os = "linux" };
	RzSigDBTarget t_cxx_android = { .lang = "c++", .os = "android" };
	RzSigDBTarget t_cxx_no_os = { .lang = "c++", .os = NULL };
	mu_assert_false(rz_sign_sigdb_entry_matches(&cpp, &t_c_linux), "c++ pack skipped on C");
	mu_assert_false(rz_sign_sigdb_entry_matches(&cpp, &t_unk_linux), "c++ pack skipped on unknown lang");
	mu_assert_true(rz_sign_sigdb_entry_matches(&cpp, &t_cxx_linux), "c++ pack allowed on c++");
	mu_assert_true(rz_sign_sigdb_entry_matches(&cpp, &t_cxx_alias), "c++ pack allowed on cxx alias");
	mu_assert_true(rz_sign_sigdb_entry_matches(&cpp, &t_msvc_linux), "c++ pack allowed on msvc C++");
	mu_assert_true(rz_sign_sigdb_entry_matches(&cpp, &t_rust_linux), "c++ pack allowed on rust");
	mu_assert_false(rz_sign_sigdb_entry_matches(&cpp, &t_cxx_android), "linux pack skipped on android");
	mu_assert_true(rz_sign_sigdb_entry_matches(&cpp, &t_cxx_no_os), "missing target OS fails open");

	// C-only pack must not match msvc C++; msvc and cxx packs match c++ (also tests CSV whitespace/trailing comma)
	RzSigDBEntry c_only = { .base_name = "libc.sig", .meta = { .has_meta = true, .lang = "c" } };
	RzSigDBEntry msvc_only = { .base_name = "msvcrt.sig", .meta = { .has_meta = true, .lang = "msvc , " } };
	RzSigDBEntry cxx_only = { .base_name = "cxx.sig", .meta = { .has_meta = true, .lang = "cxx , " } };
	mu_assert_false(rz_sign_sigdb_entry_matches(&c_only, &t_msvc_linux), "c-only pack skipped on msvc");
	mu_assert_true(rz_sign_sigdb_entry_matches(&msvc_only, &t_cxx_linux), "msvc lang pack matches c++");
	mu_assert_true(rz_sign_sigdb_entry_matches(&cxx_only, &t_cxx_linux), "cxx lang pack matches c++");
	mu_assert_false(rz_sign_sigdb_entry_matches(&cxx_only, &t_c_linux), "cxx lang pack with trailing comma skips C");

	// Pack opting into unknown/stripped C fallback
	RzSigDBEntry delphi = {
		.base_name = "delphi-rtl.sig",
		.meta = {
			.has_meta = true,
			.lang = "pascal, c, unknown",
		},
	};
	RzSigDBTarget t_pascal = { .lang = "pascal" };
	RzSigDBTarget t_go = { .lang = "go" };
	mu_assert_true(rz_sign_sigdb_entry_matches(&delphi, &t_pascal), "delphi allowed on pascal");
	mu_assert_true(rz_sign_sigdb_entry_matches(&delphi, &t_c_linux), "delphi allowed on stripped C");
	mu_assert_true(rz_sign_sigdb_entry_matches(&delphi, &t_unk_linux), "delphi allowed on unknown");
	mu_assert_false(rz_sign_sigdb_entry_matches(&delphi, &t_go), "delphi skipped on go");

	// Declarative PE toolchain & linker version range filtering + preferred minor scoring
	RzSigDBEntry vs2022 = {
		.base_name = "VisualStudio2022.sig",
		.meta = {
			.has_meta = true,
			.toolchain = "msvc",
			.linker_min = { .major = 14, .minor = 0, .has_major = true, .has_minor = true },
			.linker_max = { .major = 14, .minor = 99, .has_major = true, .has_minor = true },
			.linker_prefer_min = { .major = 14, .minor = 30, .has_major = true, .has_minor = true },
			.linker_prefer_max = { .major = 14, .minor = 49, .has_major = true, .has_minor = true },
		},
	};
	RzSigDBEntry vs2019 = {
		.base_name = "VisualStudio2019.sig",
		.meta = {
			.has_meta = true,
			.toolchain = "msvc",
			.linker_min = { .major = 14, .minor = 0, .has_major = true, .has_minor = true },
			.linker_max = { .major = 14, .minor = 99, .has_major = true, .has_minor = true },
			.linker_prefer_min = { .major = 14, .minor = 20, .has_major = true, .has_minor = true },
			.linker_prefer_max = { .major = 14, .minor = 29, .has_major = true, .has_minor = true },
		},
	};
	RzSigDBEntry vs2013 = {
		.base_name = "VisualStudio2013.sig",
		.meta = {
			.has_meta = true,
			.toolchain = "msvc",
			.linker_min = { .major = 12, .minor = 0, .has_major = true, .has_minor = true },
			.linker_max = { .major = 12, .minor = 99, .has_major = true, .has_minor = true },
		},
	};
	RzSigDBEntry mingw = {
		.base_name = "mingw32-zlib.sig",
		.meta = {
			.has_meta = true,
			.toolchain = "gnu,mingw",
		},
	};
	RzSigDBTarget t_msvc_1438 = {
		.lang = "c",
		.os = "windows",
		.toolchain = "msvc",
		.linker = { .major = 14, .minor = 38, .has_major = true, .has_minor = true },
	};
	RzSigDBTarget t_msvc_1429 = {
		.lang = "c",
		.os = "windows",
		.toolchain = "msvc",
		.linker = { .major = 14, .minor = 29, .has_major = true, .has_minor = true },
	};
	RzSigDBTarget t_msvc_1452 = {
		.lang = "c",
		.os = "windows",
		.toolchain = "msvc",
		.linker = { .major = 14, .minor = 52, .has_major = true, .has_minor = true },
	};
	RzSigDBTarget t_gnu_0238 = {
		.lang = "c",
		.os = "windows",
		.toolchain = "gnu",
		.linker = { .major = 2, .minor = 38, .has_major = true, .has_minor = true },
	};
	RzSigDBTarget t_lld_14x = {
		.lang = "c",
		.os = "windows",
		.toolchain = NULL,
		.linker = { .major = 14, .minor = 0, .has_major = true, .has_minor = false },
	};
	RzSigDBTarget t_pe_unknown = { .lang = "c", .os = "windows" };

	mu_assert_true(rz_sign_sigdb_entry_matches(&vs2022, &t_msvc_1438), "VS2022 matches 14.38");
	mu_assert_true(rz_sign_sigdb_entry_matches(&vs2022, &t_msvc_1429), "VS2022 v14x ABI-compatible with 14.29");
	mu_assert_true(rz_sign_sigdb_entry_matches(&vs2022, &t_msvc_1452), "VS2022 v14x ABI-compatible with 14.52");
	mu_assert_true(rz_sign_sigdb_entry_score(&vs2022, &t_msvc_1438) > rz_sign_sigdb_entry_score(&vs2019, &t_msvc_1438), "VS2022 ranks above VS2019 on 14.38");
	mu_assert_true(rz_sign_sigdb_entry_score(&vs2019, &t_msvc_1429) > rz_sign_sigdb_entry_score(&vs2022, &t_msvc_1429), "VS2019 ranks above VS2022 on 14.29");
	mu_assert_eq(rz_sign_sigdb_entry_score(&vs2022, &t_lld_14x), rz_sign_sigdb_entry_score(&vs2019, &t_lld_14x), "lld-link 14.* scores v14x equally without exact minor");
	mu_assert_eq(rz_sign_sigdb_entry_score(&vs2013, &t_msvc_1438), -1, "non-matching VS2013 returns score -1");
	mu_assert_false(rz_sign_sigdb_entry_matches(&vs2022, &t_gnu_0238), "VS2022 skipped on GNU ld");
	mu_assert_true(rz_sign_sigdb_entry_matches(&vs2022, &t_lld_14x), "VS2022 matches lld-link 14.*");
	mu_assert_false(rz_sign_sigdb_entry_matches(&vs2013, &t_lld_14x), "VS2013 skipped on lld-link 14.*");
	mu_assert_true(rz_sign_sigdb_entry_matches(&vs2022, &t_pe_unknown), "unknown PE toolchain/linker fails open");
	mu_assert_false(rz_sign_sigdb_entry_matches(&mingw, &t_msvc_1438), "mingw skipped on MSVC");
	mu_assert_true(rz_sign_sigdb_entry_matches(&mingw, &t_gnu_0238), "mingw allowed on GNU ld");
	mu_assert_true(rz_sign_sigdb_entry_matches(&mingw, &t_lld_14x), "mingw fails open when toolchain unknown");

	// Inverted ranges and asymmetric half-open linker bounds
	RzSigDBEntry inverted_compat = {
		.base_name = "inverted.sig",
		.meta = {
			.has_meta = true,
			.linker_min = { .major = 14, .minor = 30, .has_major = true, .has_minor = true },
			.linker_max = { .major = 14, .minor = 20, .has_major = true, .has_minor = true },
		},
	};
	mu_assert_false(rz_sign_sigdb_entry_matches(&inverted_compat, &t_msvc_1429), "inverted range rejected on exact version");
	mu_assert_false(rz_sign_sigdb_entry_matches(&inverted_compat, &t_lld_14x), "inverted range rejected on major-only wildcard");
	mu_assert_false(rz_sign_sigdb_entry_matches(&inverted_compat, &t_pe_unknown), "inverted range rejected even when target linker unknown");

	RzSigDBEntry inverted_major_only = {
		.base_name = "inverted-major.sig",
		.meta = {
			.has_meta = true,
			.linker_min = { .major = 15, .has_major = true, .has_minor = false },
			.linker_max = { .major = 14, .has_major = true, .has_minor = false },
		},
	};
	mu_assert_false(rz_sign_sigdb_entry_matches(&inverted_major_only, &t_msvc_1429), "major-only inverted range rejected");

	RzSigDBEntry inverted_prefer = {
		.base_name = "inverted-prefer.sig",
		.meta = {
			.has_meta = true,
			.linker_min = { .major = 14, .minor = 0, .has_major = true, .has_minor = true },
			.linker_max = { .major = 14, .minor = 99, .has_major = true, .has_minor = true },
			.linker_prefer_min = { .major = 14, .minor = 49, .has_major = true, .has_minor = true },
			.linker_prefer_max = { .major = 14, .minor = 30, .has_major = true, .has_minor = true },
		},
	};
	RzSigDBEntry compat_only = {
		.base_name = "compat-only.sig",
		.meta = {
			.has_meta = true,
			.linker_min = { .major = 14, .minor = 0, .has_major = true, .has_minor = true },
			.linker_max = { .major = 14, .minor = 99, .has_major = true, .has_minor = true },
		},
	};
	mu_assert_true(rz_sign_sigdb_entry_matches(&inverted_prefer, &t_msvc_1438), "valid compat range still matches with inverted prefer range");
	mu_assert_eq(rz_sign_sigdb_entry_score(&inverted_prefer, &t_msvc_1438), rz_sign_sigdb_entry_score(&compat_only, &t_msvc_1438), "inverted prefer range awards no prefer bonus");

	RzSigDBEntry min_only = {
		.base_name = "min-only.sig",
		.meta = {
			.has_meta = true,
			.linker_min = { .major = 14, .has_major = true, .has_minor = false },
		},
	};
	RzSigDBEntry max_only = {
		.base_name = "max-only.sig",
		.meta = {
			.has_meta = true,
			.linker_max = { .major = 14, .has_major = true, .has_minor = false },
		},
	};
	RzSigDBTarget t_msvc_1399 = {
		.lang = "c",
		.os = "windows",
		.toolchain = "msvc",
		.linker = { .major = 13, .minor = 99, .has_major = true, .has_minor = true },
	};
	RzSigDBTarget t_msvc_1500 = {
		.lang = "c",
		.os = "windows",
		.toolchain = "msvc",
		.linker = { .major = 15, .minor = 0, .has_major = true, .has_minor = true },
	};
	mu_assert_true(rz_sign_sigdb_entry_matches(&min_only, &t_msvc_1438), "min-only 14 matches 14.38");
	mu_assert_true(rz_sign_sigdb_entry_matches(&min_only, &t_msvc_1500), "min-only 14 matches 15.00");
	mu_assert_false(rz_sign_sigdb_entry_matches(&min_only, &t_msvc_1399), "min-only 14 rejects 13.99");
	mu_assert_true(rz_sign_sigdb_entry_matches(&max_only, &t_msvc_1438), "max-only 14 matches 14.38");
	mu_assert_true(rz_sign_sigdb_entry_matches(&max_only, &t_msvc_1399), "max-only 14 matches 13.99");
	mu_assert_false(rz_sign_sigdb_entry_matches(&max_only, &t_msvc_1500), "max-only 14 rejects 15.00");

	// Score breakdown across !has_meta, lang, os, toolchain, compat, prefer
	RzSigDBEntry legacy_cpp = { .base_name = "libstdc++.sig" };
	RzSigDBEntry legacy_plain = { .base_name = "VisualStudio2022.sig" };
	RzSigDBEntry explicit_any_cpp = { .base_name = "custom-c++.sig", .meta = { .has_meta = true } };
	RzSigDBEntry full_spec = {
		.base_name = "full.sig",
		.meta = {
			.has_meta = true,
			.lang = "c++",
			.os = "windows",
			.toolchain = "msvc",
			.linker_min = { .major = 14, .minor = 0, .has_major = true, .has_minor = true },
			.linker_max = { .major = 14, .minor = 99, .has_major = true, .has_minor = true },
			.linker_prefer_min = { .major = 14, .minor = 30, .has_major = true, .has_minor = true },
			.linker_prefer_max = { .major = 14, .minor = 49, .has_major = true, .has_minor = true },
		},
	};
	RzSigDBTarget t_msvc_cxx_1438 = {
		.lang = "msvc",
		.os = "windows",
		.toolchain = "msvc",
		.linker = { .major = 14, .minor = 38, .has_major = true, .has_minor = true },
	};
	RzSigDBTarget t_msvc_lang = { .lang = "msvc" };
	mu_assert_false(rz_sign_sigdb_entry_matches(&legacy_cpp, &t_c_linux), "legacy c++ skipped on C");
	mu_assert_false(rz_sign_sigdb_entry_matches(&legacy_cpp, &t_unk_linux), "legacy c++ skipped on unknown");
	mu_assert_true(rz_sign_sigdb_entry_matches(&legacy_cpp, &t_cxx_linux), "legacy c++ allowed on c++");
	mu_assert_true(rz_sign_sigdb_entry_matches(&legacy_cpp, &t_rust_linux), "legacy c++ allowed on rust");
	mu_assert_true(rz_sign_sigdb_entry_matches(&legacy_cpp, &t_msvc_lang), "legacy c++ allowed on msvc");
	mu_assert_true(rz_sign_sigdb_entry_matches(&legacy_plain, &t_gnu_0238), "legacy non-c++ fails open without manifest");
	mu_assert_true(rz_sign_sigdb_entry_matches(&explicit_any_cpp, &t_c_linux), "explicit empty manifest overrides legacy c++ fallback");
	mu_assert_eq(rz_sign_sigdb_entry_score(&legacy_plain, &t_gnu_0238), 0, "!has_meta matching pack scores 0");
	mu_assert_eq(rz_sign_sigdb_entry_score(&legacy_cpp, &t_c_linux), -1, "!has_meta non-matching legacy c++ scores -1");
	mu_assert_eq(rz_sign_sigdb_entry_score(&explicit_any_cpp, &t_c_linux), 0, "empty meta scores 0");
	mu_assert_eq(rz_sign_sigdb_entry_score(&cpp, &t_cxx_linux), 2, "lang + os bonus scores 2");
	mu_assert_eq(rz_sign_sigdb_entry_score(&cpp, &t_cxx_no_os), 1, "lang-only bonus scores 1");
	mu_assert_eq(rz_sign_sigdb_entry_score(&mingw, &t_gnu_0238), 2, "toolchain-only bonus scores 2");
	mu_assert_eq(rz_sign_sigdb_entry_score(&compat_only, &t_msvc_1438), 4, "compat-only bonus scores 4");
	mu_assert_eq(rz_sign_sigdb_entry_score(&full_spec, &t_msvc_cxx_1438), 16, "lang + os + toolchain + compat + prefer scores 16");

	// Empty-string fields behave like NULL/unset fields
	RzSigDBEntry empty_base_legacy = { .base_name = "" };
	RzSigDBEntry null_base_legacy = { .base_name = NULL };
	RzSigDBEntry empty_meta_fields = {
		.base_name = "empty-meta.sig",
		.meta = { .has_meta = true, .lang = "", .os = "", .toolchain = "" },
	};
	RzSigDBTarget t_empty_fields = { .lang = "", .os = "", .toolchain = "" };
	mu_assert_true(rz_sign_sigdb_entry_matches(&empty_base_legacy, &t_empty_fields), "empty base_name fails open");
	mu_assert_true(rz_sign_sigdb_entry_matches(&null_base_legacy, &t_empty_fields), "NULL base_name fails open");
	mu_assert_false(rz_sign_sigdb_entry_matches(&legacy_cpp, &t_empty_fields), "legacy c++ skips empty lang");
	mu_assert_true(rz_sign_sigdb_entry_matches(&empty_meta_fields, &t_empty_fields), "empty meta fields fail open");
	mu_assert_false(rz_sign_sigdb_entry_matches(&cpp, &t_empty_fields), "c++ pack skips empty target lang");
	mu_assert_true(rz_sign_sigdb_entry_matches(&mingw, &t_empty_fields), "toolchain pack fails open on empty target toolchain");
	mu_end;
}

bool test_flirt_sigdb_meta_load(void) {
	char *root = rz_file_temp("rz_test_sigdb_meta");
	mu_assert_notnull(root, "rz_file_temp");
	char *pe_dir = rz_file_path_join(root, RZ_JOIN_3_PATHS("pe", "x86", "64"));
	char *nested_dir = rz_file_path_join(pe_dir, "nested");
	char *elf_dir = rz_file_path_join(root, RZ_JOIN_3_PATHS("elf", "x86", "64"));
	mu_assert_true(rz_sys_mkdirp(nested_dir), "create nested pe dir");
	mu_assert_true(rz_sys_mkdirp(elf_dir), "create elf dir");

	const char *pat = "554889E5909090909090909090909090909090909090909090909090909090C3 00 0000 0020 :0000 dummy_fcn\n---\n";
	char *vs_pat = rz_file_path_join(pe_dir, "VisualStudio2022.pat");
	char *bad_pat = rz_file_path_join(pe_dir, "BadLinker.pat");
	char *bad2_pat = rz_file_path_join(pe_dir, "BadLinker2.pat");
	char *inv_pat = rz_file_path_join(pe_dir, "Inverted.pat");
	char *nested_pat = rz_file_path_join(nested_dir, "sub.pat");
	char *unlisted_pat = rz_file_path_join(pe_dir, "winsdk.pat");
	char *ndk_pat = rz_file_path_join(elf_dir, "android-ndk.pat");
	char *meta_path = rz_file_path_join(root, RZ_SIGDB_META_FILENAME);

	mu_assert_true(rz_file_dump(vs_pat, (const ut8 *)pat, (int)strlen(pat), false), "dump VS2022");
	mu_assert_true(rz_file_dump(bad_pat, (const ut8 *)pat, (int)strlen(pat), false), "dump BadLinker");
	mu_assert_true(rz_file_dump(bad2_pat, (const ut8 *)pat, (int)strlen(pat), false), "dump BadLinker2");
	mu_assert_true(rz_file_dump(inv_pat, (const ut8 *)pat, (int)strlen(pat), false), "dump Inverted");
	mu_assert_true(rz_file_dump(nested_pat, (const ut8 *)pat, (int)strlen(pat), false), "dump nested sub.pat");
	mu_assert_true(rz_file_dump(unlisted_pat, (const ut8 *)pat, (int)strlen(pat), false), "dump winsdk");
	mu_assert_true(rz_file_dump(ndk_pat, (const ut8 *)pat, (int)strlen(pat), false), "dump android-ndk");

	// Missing sigdb.sdb.txt fails open cleanly
	RzSigDb *db = rz_sign_sigdb_load_database(root, false);
	mu_assert_notnull(db, "load sigdb without metadata file");
	rz_sign_sigdb_free(db);

	const char *meta_txt =
		"/pe/x86/64/VisualStudio2022.pat\n"
		"toolchain=msvc\n"
		"linker_min=  14.00  \n"
		"linker_max=\t14.99\t\n"
		"linker_prefer_min=14.30\n"
		"linker_prefer_max=14.49\n"
		"\n"
		"/pe/x86/64/BadLinker.pat\n"
		"linker_min=14.-1\n"
		"linker_max=  14  \n"
		"linker_prefer_min=14.20x\n"
		"linker_prefer_max=14.99999999999\n"
		"\n"
		"/pe/x86/64/BadLinker2.pat\n"
		"linker_min=   \n"
		"linker_max=14x\n"
		"linker_prefer_min=4294967296\n"
		"linker_prefer_max=14.999999999999999999999999\n"
		"\n"
		"/pe/x86/64/Inverted.pat\n"
		"linker_min=15.00\n"
		"linker_max=14.99\n"
		"linker_prefer_min=14.40\n"
		"linker_prefer_max=14.20\n"
		"\n"
		"/pe/x86/64/nested/sub.pat\n"
		"lang=c++\n"
		"toolchain=msvc\n"
		"linker_min=999999999999999999999999\n"
		"\n"
		"/elf/x86/64/android-ndk.pat\n"
		"os=android\n";
	mu_assert_true(rz_file_dump(meta_path, (const ut8 *)meta_txt, (int)strlen(meta_txt), false), "dump sigdb.sdb.txt");

	db = rz_sign_sigdb_load_database(root, false);
	mu_assert_notnull(db, "load sigdb with metadata");
	RzList *entries = rz_sign_sigdb_list(db);
	db->entries->opt.finiKV = NULL;
	rz_sign_sigdb_free(db);
	mu_assert_notnull(entries, "sigdb list");
	mu_assert_eq(rz_list_length(entries), 7, "7 entries loaded");

	bool saw_vs = false;
	bool saw_bad = false;
	bool saw_bad2 = false;
	bool saw_inv = false;
	bool saw_nested = false;
	bool saw_unlisted = false;
	bool saw_ndk = false;
	RzListIter *it = NULL;
	RzSigDBEntry *e = NULL;
	rz_list_foreach (entries, it, e) {
		if (RZ_STR_EQ(e->base_name, "VisualStudio2022.pat")) {
			saw_vs = true;
			mu_assert_true(e->meta.has_meta, "vs has_meta");
			mu_assert_streq(e->meta.toolchain, "msvc", "vs toolchain");
			mu_assert_true(e->meta.linker_min.has_major && e->meta.linker_min.has_minor, "vs min parsed with whitespace");
			mu_assert_eq(e->meta.linker_min.major, 14, "vs min major");
			mu_assert_eq(e->meta.linker_min.minor, 0, "vs min minor");
			mu_assert_eq(e->meta.linker_max.major, 14, "vs max major");
			mu_assert_eq(e->meta.linker_max.minor, 99, "vs max minor");
			mu_assert_true(e->meta.linker_prefer_min.has_major && e->meta.linker_prefer_min.has_minor, "vs prefer min parsed");
			mu_assert_eq(e->meta.linker_prefer_min.minor, 30, "vs prefer min minor");
			mu_assert_eq(e->meta.linker_prefer_max.minor, 49, "vs prefer max minor");
		} else if (RZ_STR_EQ(e->base_name, "BadLinker.pat")) {
			saw_bad = true;
			mu_assert_true(e->meta.has_meta, "bad has_meta");
			mu_assert_false(e->meta.linker_min.has_major, "malformed negative minor rejected");
			mu_assert_true(e->meta.linker_max.has_major && !e->meta.linker_max.has_minor, "whitespace major-only max parsed");
			mu_assert_eq(e->meta.linker_max.major, 14, "major-only max value");
			mu_assert_false(e->meta.linker_prefer_min.has_major, "trailing garbage minor rejected");
			mu_assert_false(e->meta.linker_prefer_max.has_major, "overflow > UT32_MAX minor rejected");
		} else if (RZ_STR_EQ(e->base_name, "BadLinker2.pat")) {
			saw_bad2 = true;
			mu_assert_true(e->meta.has_meta, "bad2 has_meta");
			mu_assert_false(e->meta.linker_min.has_major, "whitespace-only linker rejected");
			mu_assert_false(e->meta.linker_max.has_major, "trailing garbage major rejected");
			mu_assert_false(e->meta.linker_prefer_min.has_major, "ERANGE major rejected");
			mu_assert_false(e->meta.linker_prefer_max.has_major, "ERANGE minor rejected");
		} else if (RZ_STR_EQ(e->base_name, "Inverted.pat")) {
			saw_inv = true;
			mu_assert_true(e->meta.has_meta, "inv has_meta");
			mu_assert_false(e->meta.linker_min.has_major, "inverted compat min cleared");
			mu_assert_false(e->meta.linker_max.has_major, "inverted compat max cleared");
			mu_assert_false(e->meta.linker_prefer_min.has_major, "inverted prefer min cleared");
			mu_assert_false(e->meta.linker_prefer_max.has_major, "inverted prefer max cleared");
		} else if (RZ_STR_EQ(e->base_name, "sub.pat")) {
			saw_nested = true;
			mu_assert_true(e->meta.has_meta, "nested entry has_meta");
			mu_assert_streq(e->meta.lang, "c++", "nested entry lang");
			mu_assert_streq(e->meta.toolchain, "msvc", "nested entry toolchain");
		} else if (RZ_STR_EQ(e->base_name, "winsdk.pat")) {
			saw_unlisted = true;
			mu_assert_false(e->meta.has_meta, "unlisted entry has_meta=false");
		} else if (RZ_STR_EQ(e->base_name, "android-ndk.pat")) {
			saw_ndk = true;
			mu_assert_true(e->meta.has_meta, "ndk has_meta");
			mu_assert_streq(e->meta.os, "android", "ndk os");
		}
	}
	mu_assert_true(saw_vs && saw_bad && saw_bad2 && saw_inv && saw_nested && saw_unlisted && saw_ndk, "all entries inspected");
	rz_list_free(entries);

	// Empty sigdb.sdb.txt fails open cleanly without leaking
	mu_assert_true(rz_file_dump(meta_path, (const ut8 *)"", 0, false), "dump empty sigdb.sdb.txt");
	db = rz_sign_sigdb_load_database(root, false);
	mu_assert_notnull(db, "load sigdb with empty metadata");
	rz_sign_sigdb_free(db);

	rz_file_rm(meta_path);
	rz_file_rm(vs_pat);
	rz_file_rm(bad_pat);
	rz_file_rm(bad2_pat);
	rz_file_rm(inv_pat);
	rz_file_rm(nested_pat);
	rz_file_rm(unlisted_pat);
	rz_file_rm(ndk_pat);
	char *pe_x86 = rz_file_path_join(root, RZ_JOIN_2_PATHS("pe", "x86"));
	char *pe_root = rz_file_path_join(root, "pe");
	char *elf_x86 = rz_file_path_join(root, RZ_JOIN_2_PATHS("elf", "x86"));
	char *elf_root = rz_file_path_join(root, "elf");
	rz_file_rm(nested_dir);
	rz_file_rm(pe_dir);
	rz_file_rm(pe_x86);
	rz_file_rm(pe_root);
	rz_file_rm(elf_dir);
	rz_file_rm(elf_x86);
	rz_file_rm(elf_root);
	rz_file_rm(root);
	free(pe_x86);
	free(pe_root);
	free(elf_x86);
	free(elf_root);
	free(meta_path);
	free(vs_pat);
	free(bad_pat);
	free(bad2_pat);
	free(inv_pat);
	free(nested_pat);
	free(unlisted_pat);
	free(ndk_pat);
	free(nested_dir);
	free(pe_dir);
	free(elf_dir);
	free(root);
	mu_end;
}

bool test_flirt_sigdb_filter_config(void) {
#define TEST_SIGDB_FCN_SIZE 0x20
#define TEST_X86_NOP        0x90
#define TEST_X86_RET        0xc3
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

	RzBinObject *obj = (core->bin && core->bin->cur) ? core->bin->cur->o : NULL;
	mu_assert_notnull(obj, "cur object");
	const char *bin_dir = (obj->plugin && RZ_STR_ISNOTEMPTY(obj->plugin->name)) ? obj->plugin->name : "any";
	char *root = rz_file_temp("rz_test_sigdb_filter");
	mu_assert_notnull(root, "rz_file_temp");
	char *bdir = rz_str_newf("%s" RZ_SYS_DIR "%s", root, bin_dir);
	char *x86 = rz_str_newf("%s" RZ_SYS_DIR "x86", bdir);
	char *dir = rz_str_newf("%s" RZ_SYS_DIR "64", x86);
	char *gated_pat = rz_str_newf("%s" RZ_SYS_DIR "pack.pat", dir);
	char *meta_path = rz_file_path_join(root, RZ_SIGDB_META_FILENAME);
	mu_assert_true(rz_sys_mkdirp(dir), "create sigdb dir");
	const char *pat = "554889E5909090909090909090909090909090909090909090909090909090C3 00 0000 0020 :0000 gated_fcn\n---\n";
	mu_assert_true(rz_file_dump(gated_pat, (const ut8 *)pat, (int)strlen(pat), false), "dump pack.pat");
	char *meta_txt = rz_str_newf("/%s/x86/64/pack.pat\nlang=c++,rust\n", bin_dir);
	mu_assert_true(rz_file_dump(meta_path, (const ut8 *)meta_txt, (int)strlen(meta_txt), false), "dump sigdb.sdb.txt");
	free(meta_txt);

	rz_config_set(core->config, "flirt.sigdb.path", root);
	rz_config_set_b(core->config, "flirt.sigdb.load.home", false);
	rz_config_set_b(core->config, "flirt.sigdb.load.system", false);
	rz_config_set_b(core->config, "flirt.sigdb.load.extra", false);

	// With flirt.sigdb.filter=true (default), manifest lang=c++,rust skips pack on unknown lang
	int n_applied = -1;
	mu_assert_true(rz_config_get_b(core->config, "flirt.sigdb.filter"), "flirt.sigdb.filter defaults true");
	mu_assert_true(rz_core_analysis_sigdb_apply(core, &n_applied, NULL), "auto apply succeeds while skipping pack");
	mu_assert_eq(n_applied, 0, "pack skipped when flirt.sigdb.filter=true");

	// With flirt.sigdb.filter=false, pack is applied in auto mode
	rz_config_set_b(core->config, "flirt.sigdb.filter", false);
	mu_assert_true(rz_core_analysis_sigdb_apply(core, &n_applied, NULL), "auto apply succeeds with filter=false");
	mu_assert_eq(n_applied, 1, "pack applied when flirt.sigdb.filter=false");

	// Verify higher-scoring pack runs before alphabetically earlier lower-scoring packs (and both score comparison directions)
	char *low_pat = rz_str_newf("%s" RZ_SYS_DIR "a_generic.pat", dir);
	char *low2_pat = rz_str_newf("%s" RZ_SYS_DIR "z_generic.pat", dir);
	char *high_pat = rz_str_newf("%s" RZ_SYS_DIR "m_specific.pat", dir);
	const char *pat_low = "554889E5909090909090909090909090909090909090909090909090909090C3 00 0000 0020 :0000 generic_fcn\n---\n";
	const char *pat_low2 = "554889E5909090909090909090909090909090909090909090909090909090C3 00 0000 0020 :0000 generic_fcn2\n---\n";
	const char *pat_high = "554889E5909090909090909090909090909090909090909090909090909090C3 00 0000 0020 :0000 preferred_fcn\n---\n";
	mu_assert_true(rz_file_rm(gated_pat), "remove gated_pat");
	mu_assert_true(rz_file_dump(low_pat, (const ut8 *)pat_low, (int)strlen(pat_low), false), "dump a_generic.pat");
	mu_assert_true(rz_file_dump(low2_pat, (const ut8 *)pat_low2, (int)strlen(pat_low2), false), "dump z_generic.pat");
	mu_assert_true(rz_file_dump(high_pat, (const ut8 *)pat_high, (int)strlen(pat_high), false), "dump m_specific.pat");
	meta_txt = rz_str_newf("/%s/x86/64/m_specific.pat\ntoolchain=msvc\n", bin_dir);
	mu_assert_true(rz_file_dump(meta_path, (const ut8 *)meta_txt, (int)strlen(meta_txt), false), "dump priority sigdb.sdb.txt");
	free(meta_txt);
	obj->lang = RZ_BIN_LANGUAGE_MSVC;
	f = rz_analysis_get_function_at(core->analysis, 0);
	mu_assert_notnull(f, "get function at 0");
	mu_assert_true(rz_analysis_function_rename(f, "fcn.00000000"), "reset function name");
	rz_analysis_function_set_lib(f, false, NULL);
	rz_flag_unset_all_in_space(core->flags, "flirt");
	rz_config_set_b(core->config, "flirt.sigdb.filter", true);
	mu_assert_true(rz_core_analysis_sigdb_apply(core, &n_applied, NULL), "auto apply priority order");
	mu_assert_eq(n_applied, 1, "one flirt match applied");
	f = rz_analysis_get_function_at(core->analysis, 0);
	mu_assert_notnull(f, "get renamed function at 0");
	mu_assert_streq(f->name, "flirt.preferred_fcn", "higher-scoring m_specific.pat beats a_generic.pat");

	// Explicit binfo->toolchain path in auto apply
	if (obj->info) {
		free(obj->info->toolchain);
		obj->info->toolchain = rz_str_dup("msvc");
		mu_assert_true(rz_analysis_function_rename(f, "fcn.00000000"), "reset function name for explicit toolchain");
		rz_analysis_function_set_lib(f, false, NULL);
		rz_flag_unset_all_in_space(core->flags, "flirt");
		mu_assert_true(rz_core_analysis_sigdb_apply(core, &n_applied, NULL), "auto apply with binfo toolchain");
		mu_assert_eq(n_applied, 1, "one flirt match with binfo toolchain");
	}

	// Explicit filter mode bypasses metadata gating and applies matching short_path
	mu_assert_true(rz_analysis_function_rename(f, "fcn.00000000"), "reset function name for explicit filter");
	rz_analysis_function_set_lib(f, false, NULL);
	rz_flag_unset_all_in_space(core->flags, "flirt");
	mu_assert_true(rz_core_analysis_sigdb_apply(core, &n_applied, "a_generic.pat"), "explicit filter apply");
	mu_assert_eq(n_applied, 1, "explicit filter matched one function");
	f = rz_analysis_get_function_at(core->analysis, 0);
	mu_assert_streq(f->name, "flirt.generic_fcn", "explicit filter applied a_generic.pat");

	// ARM Thumb 16-bit normalizes to arm/32 sigdb lookup; ARM 32-bit stays 32
	char *arm_dir = rz_str_newf("%s" RZ_SYS_DIR "arm" RZ_SYS_DIR "32", bdir);
	char *arm_root = rz_str_newf("%s" RZ_SYS_DIR "arm", bdir);
	char *arm_pat = rz_str_newf("%s" RZ_SYS_DIR "thumb_test.pat", arm_dir);
	mu_assert_true(rz_sys_mkdirp(arm_dir), "create arm/32 dir");
	mu_assert_true(rz_file_dump(arm_pat, (const ut8 *)pat_high, (int)strlen(pat_high), false), "dump thumb_test.pat");
	rz_config_set(core->config, "asm.arch", "arm");
	rz_config_set_i(core->config, "asm.bits", 16);
	mu_assert_true(rz_analysis_function_rename(f, "fcn.00000000"), "reset function name for arm16");
	rz_analysis_function_set_lib(f, false, NULL);
	rz_flag_unset_all_in_space(core->flags, "flirt");
	mu_assert_true(rz_core_analysis_sigdb_apply(core, &n_applied, NULL), "arm16 auto apply resolves arm/32 sigdb");
	rz_config_set_i(core->config, "asm.bits", 32);
	mu_assert_true(rz_core_analysis_sigdb_apply(core, &n_applied, NULL), "arm32 auto apply resolves arm/32 sigdb");
	rz_file_rm(arm_pat);
	rz_file_rm(arm_dir);
	rz_file_rm(arm_root);
	free(arm_pat);
	free(arm_dir);
	free(arm_root);

	rz_file_rm(low_pat);
	rz_file_rm(low2_pat);
	rz_file_rm(high_pat);
	free(low_pat);
	free(low2_pat);
	free(high_pat);
	rz_file_rm(meta_path);
	rz_file_rm(gated_pat);
	rz_file_rm(dir);
	rz_file_rm(x86);
	rz_file_rm(bdir);
	rz_file_rm(root);
	free(meta_path);
	free(gated_pat);
	free(dir);
	free(x86);
	free(bdir);
	free(root);
	rz_core_free(core);
#undef TEST_X86_RET
#undef TEST_X86_NOP
#undef TEST_SIGDB_FCN_SIZE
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
	mu_run_test(test_flirt_sigdb_entry_matches);
	mu_run_test(test_flirt_sigdb_meta_load);
	mu_run_test(test_flirt_sigdb_filter_config);
	return tests_passed != tests_run;
}

mu_main(all_tests)
