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

bool test_flirt_sig_stream_apply_parity(void) {
	// Multi-branch .sig exercising:
	// - shared 32-byte leading pattern split into 2 CRC groups (AD0D vs 8721)
	// - same-CRC tail-byte discrimination past byte 64 (lazy full_buf read)
	// - wildcard first byte (..9090...)
	// - unmatched subtree skipped without allocations
	// - multi-function module (:0000 + :0020), duplicate name suffix (_1),
	//   already-flirt function preservation, and non-target function preservation
	const char *pat =
		"554889E590909090909090909090909090909090909090909090909090909090 04 AD0D 0050 :0000 crc1_tail_a ^0010 ref_a "
		"9090909090909090909090909090909090909090909090909090909090909090AA\n"
		"554889E590909090909090909090909090909090909090909090909090909090 04 AD0D 0050 :0000 crc1_tail_b ^0010 ref_b "
		"9090909090909090909090909090909090909090909090909090909090909090BB\n"
		"554889E590909090909090909090909090909090909090909090909090909090 04 8721 0040 :0000 crc2_fn\n"
		"..4883EC289090909090909090909090909090909090909090909090909090C3 00 0000 0020 :0000 wild_fn\n"
		"41574156909090909090909090909090909090909090909090909090909090C3 00 0000 0040 :0000 multi_a :0020 multi_b\n"
		"DEADBEEF909090909090909090909090909090909090909090909090909090C3 04 1234 0040 :0000 never_matches ^0008 dead_ref\n"
		"---\n";

	RzBuffer *pat_buf = rz_buf_new_with_string(pat);
	mu_assert_notnull(pat_buf, "pat_buf");
	RzFlirtNode *node = rz_sign_flirt_parse_string_pattern_from_buffer(pat_buf, RZ_FLIRT_NODE_OPTIMIZE_NORMAL, NULL);
	mu_assert_notnull(node, "parse optimized pat");

	for (int deflated = 0; deflated <= 1; deflated++) {
		RzBuffer *sig_buf = rz_buf_new_with_bytes(NULL, 0);
		mu_assert_notnull(sig_buf, "sig_buf");
		RzFlirtCompressedOptions opts = {
			.version = 10,
			.arch = RZ_FLIRT_SIG_ARCH_386,
			.file = RZ_FLIRT_SIG_FILE_ALL,
			.os = RZ_FLIRT_SIG_OS_ALL,
			.app = RZ_FLIRT_SIG_APP_ALL,
			.deflate = deflated != 0,
			.libname = "stream_parity",
		};
		mu_assert_true(rz_sign_flirt_write_compressed_pattern_to_buffer(node, sig_buf, &opts), "write sig");
		ut64 sig_len = rz_buf_size(sig_buf);
		ut8 *sig_bytes = malloc(sig_len);
		mu_assert_notnull(sig_bytes, "sig_bytes");
		mu_assert_eq(rz_buf_read_at(sig_buf, 0, sig_bytes, sig_len), (st64)sig_len, "read sig bytes");
		rz_buf_free(sig_buf);

		char *tmp = rz_file_temp("rz_test_flirt_stream");
		mu_assert_notnull(tmp, "rz_file_temp");
		char *sig_path = rz_str_newf("%s.sig", tmp);
		free(tmp);
		mu_assert_notnull(sig_path, "sig_path");
		mu_assert_true(rz_file_dump(sig_path, sig_bytes, (int)sig_len, false), "dump sig");
		free(sig_bytes);

		ut8 mem[0x300];
		memset(mem, 0x90, sizeof(mem));
		// 0x000: crc1_tail_b (size 0x50, crc bytes 11223344, tail byte 0xBB at 32+4+32 = 0x44)
		static const ut8 p55[] = { 0x55, 0x48, 0x89, 0xe5 };
		static const ut8 crc1[] = { 0x11, 0x22, 0x33, 0x44 };
		static const ut8 crc2[] = { 0x55, 0x66, 0x77, 0x88 };
		memcpy(mem + 0x000, p55, sizeof(p55));
		memcpy(mem + 0x000 + 32, crc1, sizeof(crc1));
		mem[0x000 + 32 + 4 + 32] = 0xBB;

		// 0x060: crc2_fn (size 0x40, crc bytes 55667788)
		memcpy(mem + 0x060, p55, sizeof(p55));
		memcpy(mem + 0x060 + 32, crc2, sizeof(crc2));

		// 0x0c0: duplicate of crc2_fn -> should get flirt.crc2_fn_1
		memcpy(mem + 0x0c0, p55, sizeof(p55));
		memcpy(mem + 0x0c0 + 32, crc2, sizeof(crc2));

		// 0x120: wild_fn (leading byte 0x40 matches wildcard ..)
		static const ut8 pwild[] = { 0x40, 0x48, 0x83, 0xec, 0x28 };
		memcpy(mem + 0x120, pwild, sizeof(pwild));
		mem[0x120 + 0x1f] = 0xc3;

		// 0x160 + 0x180: multi_a + multi_b
		static const ut8 pmulti[] = { 0x41, 0x57, 0x41, 0x56 };
		memcpy(mem + 0x160, pmulti, sizeof(pmulti));
		mem[0x160 + 0x1f] = 0xc3;
		mem[0x180 + 0x1f] = 0xc3;

		// 0x1c0: already-matched flirt function -> must stay flirt.keep_me
		memcpy(mem + 0x1c0, p55, sizeof(p55));
		memcpy(mem + 0x1c0 + 32, crc2, sizeof(crc2));

		// 0x220: non-target function -> must remain fcn.00000220
		mem[0x220] = 0xcc;
		mem[0x220 + 0x1f] = 0xc3;

		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "rz_core_new");
		RzCoreFile *cf = rz_core_file_open(core, "malloc://768", RZ_PERM_RWX, 0);
		mu_assert_notnull(cf, "open malloc://768");
		rz_core_bin_load(core, "malloc://768", 0);
		rz_config_set(core->config, "asm.arch", "x86");
		rz_config_set_i(core->config, "asm.bits", 64);
		mu_assert_true(rz_io_write_at(core->io, 0, mem, sizeof(mem)), "write mem");

		const struct {
			ut64 addr;
			ut64 size;
			const char *name;
		} defs[] = {
			{ 0x000, 0x50, "fcn.00000000" },
			{ 0x060, 0x40, "fcn.00000060" },
			{ 0x0c0, 0x40, "fcn.000000c0" },
			{ 0x120, 0x20, "fcn.00000120" },
			{ 0x160, 0x20, "fcn.00000160" },
			{ 0x180, 0x20, "fcn.00000180" },
			{ 0x1c0, 0x40, "flirt.keep_me" },
			{ 0x220, 0x20, "fcn.00000220" },
		};
		for (size_t i = 0; i < RZ_ARRAY_SIZE(defs); i++) {
			RzAnalysisFunction *f = rz_analysis_create_function(core->analysis, defs[i].name, defs[i].addr, RZ_ANALYSIS_FCN_TYPE_FCN);
			RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, defs[i].addr, defs[i].size);
			mu_assert_notnull(f, "create fcn");
			mu_assert_notnull(bb, "create bb");
			rz_analysis_function_add_block(f, bb);
			rz_analysis_block_unref(bb);
		}

		// Arch mismatch must fail cleanly without modifying functions.
		mu_assert_false(rz_sign_flirt_apply(core->analysis, sig_path, RZ_FLIRT_SIG_ARCH_ARM), "arch mismatch fails");
		mu_assert_true(rz_sign_flirt_apply(core->analysis, sig_path, RZ_FLIRT_SIG_ARCH_386), "stream apply succeeds");
		rz_file_rm(sig_path);
		free(sig_path);

		mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x000)->name, "flirt.crc1_tail_b", "tail byte past 64B matched");
		mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x060)->name, "flirt.crc2_fn", "second CRC group matched");
		mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x0c0)->name, "flirt.crc2_fn_1", "duplicate name suffixed");
		mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x120)->name, "flirt.wild_fn", "wildcard first byte matched");
		mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x160)->name, "flirt.multi_a", "multi-func primary matched");
		mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x180)->name, "flirt.multi_b", "multi-func secondary matched");
		mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x1c0)->name, "flirt.keep_me", "existing flirt function preserved");
		mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x220)->name, "fcn.00000220", "non-target function unchanged");

		rz_core_free(core);
	}

	rz_sign_flirt_node_free(node);
	rz_buf_free(pat_buf);
	mu_end;
}

bool test_flirt_sig_stream_apply_truncated(void) {
	const char *pat =
		"554889E5909090909090909090909090909090909090909090909090909090C3 04 1111 0040 :0000 mod_a ^0010 ref_a AABBCCDD\n"
		"554889E5909090909090909090909090909090909090909090909090909090C3 04 1111 0040 :0000 mod_b ^0010 ref_b 11223344\n"
		"DEADBEEF909090909090909090909090909090909090909090909090909090C3 04 2222 0040 :0000 mod_skip\n"
		"---\n";
	RzBuffer *pat_buf = rz_buf_new_with_string(pat);
	mu_assert_notnull(pat_buf, "pat_buf");
	RzFlirtNode *node = rz_sign_flirt_parse_string_pattern_from_buffer(pat_buf, RZ_FLIRT_NODE_OPTIMIZE_NORMAL, NULL);
	mu_assert_notnull(node, "parse pat");

	RzBuffer *sig_buf = rz_buf_new_with_bytes(NULL, 0);
	mu_assert_notnull(sig_buf, "sig_buf");
	RzFlirtCompressedOptions opts = {
		.version = 10,
		.arch = RZ_FLIRT_SIG_ARCH_386,
		.file = RZ_FLIRT_SIG_FILE_ALL,
		.os = RZ_FLIRT_SIG_OS_ALL,
		.app = RZ_FLIRT_SIG_APP_ALL,
		.deflate = false,
		.libname = "stream_trunc",
	};
	mu_assert_true(rz_sign_flirt_write_compressed_pattern_to_buffer(node, sig_buf, &opts), "write sig");
	ut64 full_len = rz_buf_size(sig_buf);
	ut8 *sig_bytes = malloc(full_len);
	mu_assert_notnull(sig_bytes, "sig_bytes");
	mu_assert_eq(rz_buf_read_at(sig_buf, 0, sig_bytes, full_len), (st64)full_len, "read sig");
	rz_buf_free(sig_buf);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://64", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://64");
	rz_core_bin_load(core, "malloc://64", 0);
	ut8 code[64];
	memset(code, 0x90, sizeof(code));
	code[0] = 0x55;
	code[1] = 0x48;
	code[2] = 0x89;
	code[3] = 0xe5;
	code[31] = 0xc3;
	mu_assert_true(rz_io_write_at(core->io, 0, code, sizeof(code)), "write code");
	RzAnalysisFunction *f = rz_analysis_create_function(core->analysis, "fcn.00000000", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, 0, sizeof(code));
	mu_assert_notnull(f, "create fcn");
	mu_assert_notnull(bb, "create bb");
	rz_analysis_function_add_block(f, bb);
	rz_analysis_block_unref(bb);

	char *tmp = rz_file_temp("rz_test_flirt_stream_trunc");
	mu_assert_notnull(tmp, "rz_file_temp");
	char *sig_path = rz_str_newf("%s.sig", tmp);
	free(tmp);
	mu_assert_notnull(sig_path, "sig_path");

	for (ut64 trunc_len = 0; trunc_len < full_len; trunc_len++) {
		mu_assert_true(rz_file_dump(sig_path, sig_bytes, (int)trunc_len, false), "dump trunc sig");
		mu_assert_false(rz_sign_flirt_apply(core->analysis, sig_path, RZ_FLIRT_SIG_ARCH_386),
			"truncated .sig must fail cleanly in streaming apply");
	}
	rz_file_rm(sig_path);
	free(sig_path);
	free(sig_bytes);
	rz_core_free(core);
	rz_sign_flirt_node_free(node);
	rz_buf_free(pat_buf);
	mu_end;
}

bool test_flirt_sig_stream_long_name_and_empty_cands(void) {
	// Build a 2-module uncompressed v10 .sig directly where module 1 has a >RZ_FLIRT_NAME_MAX
	// (1100-byte) symbol name that must be skipped without desyncing module 2.
	RzBuffer *sig_buf = rz_buf_new_empty(0);
	mu_assert_notnull(sig_buf, "sig_buf");

	// Write minimal v10 uncompressed header (arch=386, libname="longname")
	const ut8 hdr_prefix[] = {
		'I',
		'D',
		'A',
		'S',
		'G',
		'N',
		10, // version
		RZ_FLIRT_SIG_ARCH_386, // arch
		0xff,
		0xff,
		0xff,
		0xff, // file_types
		0xff,
		0xff, // os_types
		0xff,
		0xff, // app_types
		0x00,
		0x00, // features (uncompressed)
		0x00,
		0x00, // old n_functions
		0x00,
		0x00, // crc16
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0, // ctype[12]
		8, // library_name_len
		0x00,
		0x00, // crc16_ctypes
		0x02,
		0x00,
		0x00,
		0x00, // v6+ n_functions
		0x20,
		0x00, // v8+ pattern_size
		0x00,
		0x00, // v10 unknown
		'l',
		'o',
		'n',
		'g',
		'n',
		'a',
		'm',
		'e',
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, hdr_prefix, sizeof(hdr_prefix)), "append hdr");

	// Root tree: 1 child node of length 4 bytes (55 48 89 e5), variant_mask = 0
	const ut8 tree_hdr[] = {
		0x01, // 1 child
		0x04, // len = 4
		0x00, // variant_mask = 0
		0x55,
		0x48,
		0x89,
		0xe5, // pattern bytes
		0x00, // leaf (0 children)
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, tree_hdr, sizeof(tree_hdr)), "append tree_hdr");

	// Module 1: crc_len=4, crc=0x1111 (will NOT match our function, exercises skip path),
	// module_len=0x20, offset=0, 1100-byte ASCII name, flags=IDASIG_PARSE_MORE_MODULES (0x10)
	const ut8 mod1_hdr[] = { 0x04, 0x11, 0x11, 0x20, 0x00 };
	mu_assert_true(rz_buf_append_bytes(sig_buf, mod1_hdr, sizeof(mod1_hdr)), "append mod1_hdr");
	ut8 long_name[1100];
	memset(long_name, 'A', sizeof(long_name));
	mu_assert_true(rz_buf_append_bytes(sig_buf, long_name, sizeof(long_name)), "append long_name");
	ut8 more_mod_flag = 0x10; // IDASIG_PARSE_MORE_MODULES
	mu_assert_true(rz_buf_append_bytes(sig_buf, &more_mod_flag, 1), "append more_mod_flag");

	// Module 2: crc_len=0, crc=0x0000 (matches our function), module_len=0x20, offset=0,
	// name="after_long_sym", flags=0x00
	const ut8 mod2[] = {
		0x00,
		0x00,
		0x00, // crc_len=0, crc=0
		0x20, // module_len
		0x00, // pub offset=0
		'a',
		'f',
		't',
		'e',
		'r',
		'_',
		'l',
		'o',
		'n',
		'g',
		'_',
		's',
		'y',
		'm',
		0x00, // flags=0
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, mod2, sizeof(mod2)), "append mod2");

	ut64 sig_len = rz_buf_size(sig_buf);
	ut8 *sig_bytes = malloc(sig_len);
	mu_assert_notnull(sig_bytes, "sig_bytes");
	mu_assert_eq(rz_buf_read_at(sig_buf, 0, sig_bytes, sig_len), (st64)sig_len, "read sig");
	rz_buf_free(sig_buf);

	char *tmp = rz_file_temp("rz_test_flirt_longname");
	mu_assert_notnull(tmp, "rz_file_temp");
	char *sig_path = rz_str_newf("%s.sig", tmp);
	free(tmp);
	mu_assert_notnull(sig_path, "sig_path");
	mu_assert_true(rz_file_dump(sig_path, sig_bytes, (int)sig_len, false), "dump longname sig");
	free(sig_bytes);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://64", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://64");
	rz_core_bin_load(core, "malloc://64", 0);
	ut8 code[64];
	memset(code, 0x90, sizeof(code));
	code[0] = 0x55;
	code[1] = 0x48;
	code[2] = 0x89;
	code[3] = 0xe5;
	code[31] = 0xc3;
	mu_assert_true(rz_io_write_at(core->io, 0, code, sizeof(code)), "write code");
	RzAnalysisFunction *f = rz_analysis_create_function(core->analysis, "fcn.00000000", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, 0, sizeof(code));
	mu_assert_notnull(f, "create fcn");
	mu_assert_notnull(bb, "create bb");
	rz_analysis_function_add_block(f, bb);
	rz_analysis_block_unref(bb);

	// 1. Streaming apply skips the 1100-byte name in module 1 cleanly and matches module 2
	mu_assert_true(rz_sign_flirt_apply(core->analysis, sig_path, RZ_FLIRT_SIG_ARCH_386), "apply longname sig");
	f = rz_analysis_get_function_at(core->analysis, 0);
	mu_assert_notnull(f, "fcn at 0");
	mu_assert_streq(f->name, "flirt.after_long_sym", "module after >1024-byte name matched cleanly");

	// 2. Re-applying when 0 unmatched candidates remain succeeds without inflating body
	mu_assert_true(rz_sign_flirt_apply(core->analysis, sig_path, RZ_FLIRT_SIG_ARCH_386), "apply with 0 candidates returns true");

	rz_file_rm(sig_path);
	free(sig_path);
	rz_core_free(core);
	mu_end;
}

bool test_flirt_sig_stream_skip_unmapped_and_distant_tail(void) {
	// Build a 2-module uncompressed v10 .sig with shared 32B prelude + 4B CRC16 (AD0D)
	// and a distant tail byte at offset 0x200 (byte 32+4+0x200 = 0x224 > FLIRT_WINDOW_MIN_SIZE).
	RzBuffer *sig_buf = rz_buf_new_empty(0);
	mu_assert_notnull(sig_buf, "sig_buf");

	const ut8 hdr_prefix[] = {
		'I',
		'D',
		'A',
		'S',
		'G',
		'N',
		10, // version
		RZ_FLIRT_SIG_ARCH_386,
		0xff,
		0xff,
		0xff,
		0xff, // file_types
		0xff,
		0xff, // os_types
		0xff,
		0xff, // app_types
		0x00,
		0x00, // features (uncompressed)
		0x00,
		0x00, // old_n_functions
		0x00,
		0x00, // crc16
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0, // ctype[12]
		7, // library_name_len
		0x00,
		0x00, // ctypes_crc16
		0x02,
		0x00,
		0x00,
		0x00, // n_functions (v6+)
		0x20,
		0x00, // pattern_size (v8+)
		0x00,
		0x00, // unknown (v10)
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, hdr_prefix, sizeof(hdr_prefix)), "hdr");
	mu_assert_true(rz_buf_append_bytes(sig_buf, (const ut8 *)"distail", 7), "libname");

	// Root: 1 child, len=4, mask=0 (all exact), pat = 55 48 89 E5
	// Leaf: crc_len=4, crc16=0xAD0D, two modules with distant tail byte at varint offset 0x200 (0x82 0x00)
	const ut8 body[] = {
		1, // root: 1 child
		4, // len = 4
		0x00, // variant mask = 0
		0x55,
		0x48,
		0x89,
		0xe5, // exact pattern
		0, // leaf
		4, // crc_length = 4
		0xAD,
		0x0D, // crc16 = 0xAD0D (for 11 22 33 44)
		// Module 1: mod_len=0x8800 (varint: 0x88 0x00 -> 0x400), pub="distant_tail_a", tail(0x200)=0xAA
		0x88,
		0x00,
		0x00, // offset=0
		'd',
		'i',
		's',
		't',
		'a',
		'n',
		't',
		'_',
		't',
		'a',
		'i',
		'l',
		'_',
		'a',
		0x02 | 0x08, // IDASIG_PARSE_READ_TAIL_BYTES | IDASIG_PARSE_MORE_MODULES_WITH_SAME_CRC
		1, // 1 tail byte
		0x82,
		0x00, // offset = 0x200
		0xAA, // value = 0xAA
		// Module 2: mod_len=0x400, pub="distant_tail_b", tail(0x200)=0xDD
		0x88,
		0x00,
		0x00, // offset=0
		'd',
		'i',
		's',
		't',
		'a',
		'n',
		't',
		'_',
		't',
		'a',
		'i',
		'l',
		'_',
		'b',
		0x02, // IDASIG_PARSE_READ_TAIL_BYTES
		1, // 1 tail byte
		0x82,
		0x00, // offset = 0x200
		0xDD, // value = 0xDD
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, body, sizeof(body)), "body");

	ut64 sig_len = rz_buf_size(sig_buf);
	ut8 *sig_bytes = malloc(sig_len);
	mu_assert_notnull(sig_bytes, "sig_bytes");
	mu_assert_eq(rz_buf_read_at(sig_buf, 0, sig_bytes, sig_len), (st64)sig_len, "read sig");
	rz_buf_free(sig_buf);

	char *tmp = rz_file_temp("rz_test_flirt_distail");
	mu_assert_notnull(tmp, "rz_file_temp");
	char *sig_path = rz_str_newf("%s.sig", tmp);
	free(tmp);
	mu_assert_notnull(sig_path, "sig_path");
	mu_assert_true(rz_file_dump(sig_path, sig_bytes, (int)sig_len, false), "dump sig");
	free(sig_bytes);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x1000", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://0x1000");
	rz_core_bin_load(core, "malloc://0x1000", 0);

	ut8 mem[0x1000];
	memset(mem, 0x90, sizeof(mem));
	static const ut8 p55[] = { 0x55, 0x48, 0x89, 0xe5 };
	static const ut8 crc1[] = { 0x11, 0x22, 0x33, 0x44 };
	memcpy(mem, p55, sizeof(p55));
	memcpy(mem + 32, crc1, sizeof(crc1));
	mem[32 + 4 + 0x200] = 0xDD;
	mu_assert_true(rz_io_write_at(core->io, 0, mem, sizeof(mem)), "write mem");

	// 1. Unmapped function must be skipped without aborting apply.
	RzAnalysisFunction *f_unmapped = rz_analysis_create_function(core->analysis, "fcn.unmapped", 0x900000, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb_unmapped = rz_analysis_create_block(core->analysis, 0x900000, 0x40);
	mu_assert_notnull(f_unmapped, "create unmapped fcn");
	mu_assert_notnull(bb_unmapped, "create unmapped bb");
	rz_analysis_function_add_block(f_unmapped, bb_unmapped);
	rz_analysis_block_unref(bb_unmapped);

	// 2. Oversized function (> INT_MAX) must be skipped without aborting apply.
	RzAnalysisFunction *f_huge = rz_analysis_create_function(core->analysis, "fcn.huge", 0x2000000, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb_huge = rz_analysis_create_block(core->analysis, 0x2000000, (ut64)INT_MAX + 0x10);
	mu_assert_notnull(f_huge, "create huge fcn");
	mu_assert_notnull(bb_huge, "create huge bb");
	rz_analysis_function_add_block(f_huge, bb_huge);
	rz_analysis_block_unref(bb_huge);

	// 3. Valid 0x800-byte function with distant tail byte at offset 0x224 (> 288B window).
	RzAnalysisFunction *f_valid = rz_analysis_create_function(core->analysis, "fcn.00000000", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb_valid = rz_analysis_create_block(core->analysis, 0, 0x800);
	mu_assert_notnull(f_valid, "create valid fcn");
	mu_assert_notnull(bb_valid, "create valid bb");
	rz_analysis_function_add_block(f_valid, bb_valid);
	rz_analysis_block_unref(bb_valid);

	mu_assert_true(rz_sign_flirt_apply(core->analysis, sig_path, RZ_FLIRT_SIG_ARCH_386),
		"apply skips unmapped/oversized functions and matches valid function");
	mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0)->name, "flirt.distant_tail_b",
		"distant tail byte matched via targeted tail read");
	mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x900000)->name, "fcn.unmapped",
		"unmapped function preserved");
	mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x2000000)->name, "fcn.huge",
		"oversized function preserved");

	rz_file_rm(sig_path);
	free(sig_path);
	rz_core_free(core);
	mu_end;
}

static ut16 test_flirt_crc16(const ut8 *data, size_t len) {
	ut32 crc = 0xFFFF;
	if (len == 0) {
		return 0;
	}
	for (size_t idx = 0; idx < len; idx++) {
		ut32 b = data[idx];
		for (ut8 i = 0; i < 8; i++) {
			if ((crc ^ b) & 1) {
				crc = (crc >> 1) ^ 0x8408;
			} else {
				crc >>= 1;
			}
			b >>= 1;
		}
	}
	crc = ~crc;
	return (ut16)((crc << 8) | ((crc >> 8) & 0xff));
}

static bool test_flirt_append_v10_hdr(RzBuffer *sig_buf, const char *libname, ut32 n_funcs) {
	size_t nlen = strlen(libname);
	if (nlen > 0xff) {
		return false;
	}
	ut8 hdr[] = {
		'I',
		'D',
		'A',
		'S',
		'G',
		'N',
		10, // version
		RZ_FLIRT_SIG_ARCH_386,
		0xff,
		0xff,
		0xff,
		0xff, // file_types
		0xff,
		0xff, // os_types
		0xff,
		0xff, // app_types
		0x00,
		0x00, // features (uncompressed)
		0x00,
		0x00, // old_n_functions
		0x00,
		0x00, // crc16
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
		0, // ctype[12]
		(ut8)nlen, // library_name_len
		0x00,
		0x00, // ctypes_crc16
		(ut8)(n_funcs & 0xff),
		(ut8)((n_funcs >> 8) & 0xff),
		(ut8)((n_funcs >> 16) & 0xff),
		(ut8)((n_funcs >> 24) & 0xff),
		0x20,
		0x00, // pattern_size
		0x00,
		0x00, // v10 unknown
	};
	return rz_buf_append_bytes(sig_buf, hdr, sizeof(hdr)) &&
		(nlen == 0 || rz_buf_append_bytes(sig_buf, (const ut8 *)libname, nlen));
}

static bool test_flirt_append_vle32(RzBuffer *buf, ut32 val) {
	ut8 tmp[5];
	size_t n = 0;
	if (val > 0x1FFFFFFF) {
		n = 5;
		tmp[0] = 0xFF;
		tmp[1] = (val >> 24) & 0xFF;
		tmp[2] = (val >> 16) & 0xFF;
		tmp[3] = (val >> 8) & 0xFF;
		tmp[4] = val & 0xFF;
	} else if (val > 0x3FFF) {
		n = 4;
		tmp[0] = 0xC0 | ((val >> 24) & 0x3F);
		tmp[1] = (val >> 16) & 0xFF;
		tmp[2] = (val >> 8) & 0xFF;
		tmp[3] = val & 0xFF;
	} else if (val > 0x7F) {
		n = 2;
		tmp[0] = 0x80 | ((val >> 8) & 0x3F);
		tmp[1] = val & 0xFF;
	} else {
		n = 1;
		tmp[0] = val & 0xFF;
	}
	return rz_buf_append_bytes(buf, tmp, n);
}

bool test_flirt_sig_stream_root_leaf(void) {
	// Root-leaf .sig (tree_nodes == 0 at depth == 0) must not crash when idx_pool is NULL,
	// must leave functions untouched (parity with full-trie node_match_functions), and must
	// still reject truncated root-leaf payloads.
	RzBuffer *sig_buf = rz_buf_new_empty(0);
	mu_assert_notnull(sig_buf, "sig_buf");
	mu_assert_true(test_flirt_append_v10_hdr(sig_buf, "rootleaf", 1), "append v10 hdr");
	const ut8 body[] = {
		0x00, // tree_nodes == 0 at root (depth == 0)
		0x00,
		0x00,
		0x00, // crc_len=0, crc16=0
		0x20, // module_length=0x20
		0x00, // pub offset=0
		'r',
		'o',
		'o',
		't',
		'_',
		'l',
		'e',
		'a',
		'f',
		'_',
		'f',
		'n',
		0x00, // flags=0
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, body, sizeof(body)), "append root-leaf body");

	ut64 sig_len = rz_buf_size(sig_buf);
	ut8 *sig_bytes = malloc(sig_len);
	mu_assert_notnull(sig_bytes, "sig_bytes");
	mu_assert_eq(rz_buf_read_at(sig_buf, 0, sig_bytes, sig_len), (st64)sig_len, "read sig");
	rz_buf_free(sig_buf);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://64", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://64");
	rz_core_bin_load(core, "malloc://64", 0);
	ut8 code[64];
	memset(code, 0x90, sizeof(code));
	code[0] = 0x55;
	code[31] = 0xc3;
	mu_assert_true(rz_io_write_at(core->io, 0, code, sizeof(code)), "write code");
	RzAnalysisFunction *f = rz_analysis_create_function(core->analysis, "fcn.00000000", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, 0, sizeof(code));
	mu_assert_notnull(f, "create fcn");
	mu_assert_notnull(bb, "create bb");
	rz_analysis_function_add_block(f, bb);
	rz_analysis_block_unref(bb);

	char *tmp = rz_file_temp("rz_test_flirt_rootleaf");
	mu_assert_notnull(tmp, "rz_file_temp");
	char *sig_path = rz_str_newf("%s.sig", tmp);
	free(tmp);
	mu_assert_notnull(sig_path, "sig_path");

	mu_assert_true(rz_file_dump(sig_path, sig_bytes, (int)sig_len, false), "dump valid root-leaf sig");
	mu_assert_true(rz_sign_flirt_apply(core->analysis, sig_path, RZ_FLIRT_SIG_ARCH_386),
		"root-leaf .sig applies without crash");
	mu_assert_streq(f->name, "fcn.00000000", "root-leaf matches nothing (parity with full trie)");
	mu_assert_false(f->is_lib, "unmatched function not marked is_lib");

	// Truncated root-leaf must fail cleanly.
	mu_assert_true(rz_file_dump(sig_path, sig_bytes, (int)(sig_len - 4), false), "dump truncated root-leaf sig");
	mu_assert_false(rz_sign_flirt_apply(core->analysis, sig_path, RZ_FLIRT_SIG_ARCH_386),
		"truncated root-leaf .sig fails cleanly");

	rz_file_rm(sig_path);
	free(sig_path);
	free(sig_bytes);
	rz_core_free(core);
	mu_end;
}

bool test_flirt_sig_stream_partial_mapped_window(void) {
	// Function A at 0x1000 (linear size 0x120 = 288):
	//   [0x1000, 0x1048) (72 bytes) mapped RWX, [0x1048, 0x1120) mapped non-readable (RZ_PERM_NONE).
	//   Speculative 288-byte window read fails, exact retry for need_len=72 (crc_length=40) must succeed!
	// Function B at 0x2000 (linear size 0x120 = 288):
	//   [0x2000, 0x2040) (64 bytes) mapped RWX, [0x2040, 0x2120) completely unmapped.
	//   After longer CRC groups (crc_length=80 and crc_length=40) fail to read past 64 bytes,
	//   Function B must NOT be poisoned so a shorter CRC group (crc_length=16, need_len=48) matches!
	ut8 buf_a[72];
	ut8 buf_b[64];
	memset(buf_a, 0x90, sizeof(buf_a));
	memset(buf_b, 0x90, sizeof(buf_b));
	static const ut8 prolog[] = { 0x55, 0x48, 0x89, 0xe5 };
	memcpy(buf_a, prolog, sizeof(prolog));
	memcpy(buf_b, prolog, sizeof(prolog));
	for (size_t i = 32; i < sizeof(buf_a); i++) {
		buf_a[i] = (ut8)(0x30 + (i - 32));
	}
	for (size_t i = 32; i < sizeof(buf_b); i++) {
		buf_b[i] = (ut8)(0xa0 + (i - 32));
	}
	ut16 crc_a_40 = test_flirt_crc16(buf_a + 32, 40);
	ut16 crc_b_16 = test_flirt_crc16(buf_b + 32, 16);

	RzBuffer *sig_buf = rz_buf_new_empty(0);
	mu_assert_notnull(sig_buf, "sig_buf");
	mu_assert_true(test_flirt_append_v10_hdr(sig_buf, "partial", 3), "append v10 hdr");

	// Root: 1 child, len=4 (55 48 89 e5), leaf with 4 CRC groups:
	//   Group 1: crc_length=80 (need_len=112) -> fails on both A and B (clamps max_readable_len=111)
	//   Group 1b: crc_length=96 (need_len=128) -> fast-rejected via need_len > max_readable_len
	//   Group 2: crc_length=40 (need_len=72), crc=crc_a_40 -> matches A via exact retry, fails on B
	//   Group 3: crc_length=16 (need_len=48), crc=crc_b_16 -> matches B from cached 64B prefix
	const ut8 tree_hdr[] = {
		0x01, // 1 child
		0x04, // len=4
		0x00, // variant_mask=0
		0x55,
		0x48,
		0x89,
		0xe5,
		0x00, // leaf
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, tree_hdr, sizeof(tree_hdr)), "append tree_hdr");

	const ut8 grp1[] = {
		80, // crc_length=80 (need_len=112)
		0x12,
		0x34, // crc16
		0x81,
		0x20, // module_len=0x120
		0x00, // offset=0
		'l',
		'o',
		'n',
		'g',
		'_',
		'c',
		'r',
		'c',
		'_',
		'f',
		'n',
		0x10, // IDASIG_PARSE_MORE_MODULES
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, grp1, sizeof(grp1)), "append grp1");

	const ut8 grp1b[] = {
		96, // crc_length=96 (need_len=128 > max_readable_len=111)
		0x56,
		0x78, // crc16
		0x81,
		0x20, // module_len=0x120
		0x00, // offset=0
		't',
		'o',
		'o',
		'_',
		'l',
		'o',
		'n',
		'g',
		'_',
		'f',
		'n',
		0x10, // IDASIG_PARSE_MORE_MODULES
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, grp1b, sizeof(grp1b)), "append grp1b");

	const ut8 grp2[] = {
		40, // crc_length=40 (need_len=72)
		(ut8)(crc_a_40 >> 8),
		(ut8)(crc_a_40 & 0xff),
		0x48, // module_len=0x48
		0x00, // offset=0
		'e',
		'x',
		'a',
		'c',
		't',
		'_',
		'7',
		'2',
		'_',
		'f',
		'n',
		0x10, // IDASIG_PARSE_MORE_MODULES
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, grp2, sizeof(grp2)), "append grp2");

	const ut8 grp3[] = {
		16, // crc_length=16 (need_len=48)
		(ut8)(crc_b_16 >> 8),
		(ut8)(crc_b_16 & 0xff),
		0x40, // module_len=0x40
		0x00, // offset=0
		's',
		'h',
		'o',
		'r',
		't',
		'_',
		'4',
		'8',
		'_',
		'f',
		'n',
		0x00, // flags=0
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, grp3, sizeof(grp3)), "append grp3");

	ut64 sig_len = rz_buf_size(sig_buf);
	ut8 *sig_bytes = malloc(sig_len);
	mu_assert_notnull(sig_bytes, "sig_bytes");
	mu_assert_eq(rz_buf_read_at(sig_buf, 0, sig_bytes, sig_len), (st64)sig_len, "read sig");
	rz_buf_free(sig_buf);

	char *tmp = rz_file_temp("rz_test_flirt_partial");
	mu_assert_notnull(tmp, "rz_file_temp");
	char *sig_path = rz_str_newf("%s.sig", tmp);
	free(tmp);
	mu_assert_notnull(sig_path, "sig_path");
	mu_assert_true(rz_file_dump(sig_path, sig_bytes, (int)sig_len, false), "dump partial sig");
	free(sig_bytes);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	// Map [0x1000, 0x1048) RWX + [0x1048, 0x1120) non-readable guard page (perm 0).
	RzIODesc *desc_a = rz_io_open_at(core->io, "malloc://72", RZ_PERM_RWX, 0644, 0x1000, NULL);
	mu_assert_notnull(desc_a, "open desc_a");
	RzIODesc *desc_guard = rz_io_open_nomap(core->io, "malloc://216", RZ_PERM_RWX, 0644);
	mu_assert_notnull(desc_guard, "open desc_guard");
	mu_assert_notnull(rz_io_map_add(core->io, desc_guard->fd, 0, 0, 0x1048, 216), "map guard page");
	// Map [0x2000, 0x2040) RWX with [0x2040, 0x2120) completely unmapped.
	RzIODesc *desc_b = rz_io_open_at(core->io, "malloc://64", RZ_PERM_RWX, 0644, 0x2000, NULL);
	mu_assert_notnull(desc_b, "open desc_b");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	mu_assert_true(rz_io_write_at(core->io, 0x1000, buf_a, sizeof(buf_a)), "write buf_a");
	mu_assert_true(rz_io_write_at(core->io, 0x2000, buf_b, sizeof(buf_b)), "write buf_b");
	// Sanity-check IO precondition: speculative 224B read across guard page fails, exact 8B read succeeds.
	ut8 probe[224] = { 0 };
	mu_assert_false(rz_io_read_at_mapped(core->io, 0x1040, probe, 224), "speculative read across guard fails");
	mu_assert_true(rz_io_read_at_mapped(core->io, 0x1040, probe, 8), "exact 8B read up to 72 succeeds");

	RzAnalysisFunction *fa = rz_analysis_create_function(core->analysis, "fcn.00001000", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bba = rz_analysis_create_block(core->analysis, 0x1000, 288);
	mu_assert_notnull(fa, "create fa");
	mu_assert_notnull(bba, "create bba");
	rz_analysis_function_add_block(fa, bba);
	rz_analysis_block_unref(bba);

	RzAnalysisFunction *fb = rz_analysis_create_function(core->analysis, "fcn.00002000", 0x2000, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bbb = rz_analysis_create_block(core->analysis, 0x2000, 288);
	mu_assert_notnull(fb, "create fb");
	mu_assert_notnull(bbb, "create bbb");
	rz_analysis_function_add_block(fb, bbb);
	rz_analysis_block_unref(bbb);

	mu_assert_true(rz_sign_flirt_apply(core->analysis, sig_path, RZ_FLIRT_SIG_ARCH_386),
		"partial-mapped streaming apply succeeds");
	mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x1000)->name, "flirt.exact_72_fn",
		"crc_length=40 (need_len=72) matched via exact retry after speculative 288B failure");
	mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x2000)->name, "flirt.short_48_fn",
		"shorter crc_length=16 leaf still matches after longer unmapped CRC read failed");

	rz_file_rm(sig_path);
	free(sig_path);
	rz_core_free(core);
	mu_end;
}

bool test_flirt_sig_stream_is_lib_and_sym_skip(void) {
	// Verify streaming .sig apply:
	// 1. Sets is_lib=true and lib_name (filename stem) on matched primary & secondary functions.
	// 2. Marks RZ_ANALYSIS_FCN_TYPE_SYM functions is_lib=true without renaming them to flirt.*,
	//    and skips re-matching them on a subsequent .sig apply even though name != "flirt.*".
	// 3. Skips pre-tagged is_lib=true primary and secondary functions.
	const char *pat_a =
		"554889E5909090909090909090909090909090909090909090909090909090C3 00 0000 0040 :0000 prim_a :0020 sec_a\n"
		"41574156909090909090909090909090909090909090909090909090909090C3 00 0000 0020 :0000 sym_match_a\n"
		"---\n";
	const char *pat_b =
		"41574156909090909090909090909090909090909090909090909090909090C3 00 0000 0020 :0000 sym_match_b\n"
		"---\n";

	RzBuffer *pb_a = rz_buf_new_with_string(pat_a);
	RzBuffer *pb_b = rz_buf_new_with_string(pat_b);
	mu_assert_notnull(pb_a, "pb_a");
	mu_assert_notnull(pb_b, "pb_b");
	RzFlirtNode *node_a = rz_sign_flirt_parse_string_pattern_from_buffer(pb_a, RZ_FLIRT_NODE_OPTIMIZE_NORMAL, NULL);
	RzFlirtNode *node_b = rz_sign_flirt_parse_string_pattern_from_buffer(pb_b, RZ_FLIRT_NODE_OPTIMIZE_NORMAL, NULL);
	mu_assert_notnull(node_a, "node_a");
	mu_assert_notnull(node_b, "node_b");

	RzFlirtCompressedOptions opts = {
		.version = 10,
		.arch = RZ_FLIRT_SIG_ARCH_386,
		.file = RZ_FLIRT_SIG_FILE_ALL,
		.os = RZ_FLIRT_SIG_OS_ALL,
		.app = RZ_FLIRT_SIG_APP_ALL,
		.deflate = true,
		.libname = "libtest",
	};
	RzBuffer *sb_a = rz_buf_new_empty(0);
	RzBuffer *sb_b = rz_buf_new_empty(0);
	mu_assert_notnull(sb_a, "sb_a");
	mu_assert_notnull(sb_b, "sb_b");
	mu_assert_true(rz_sign_flirt_write_compressed_pattern_to_buffer(node_a, sb_a, &opts), "write sig_a");
	mu_assert_true(rz_sign_flirt_write_compressed_pattern_to_buffer(node_b, sb_b, &opts), "write sig_b");

	char *tmp_a = rz_file_temp("rz_test_flirt_islib_a");
	char *tmp_b = rz_file_temp("rz_test_flirt_islib_b");
	mu_assert_notnull(tmp_a, "tmp_a");
	mu_assert_notnull(tmp_b, "tmp_b");
	char *sig_path_a = rz_str_newf("%s.sig", tmp_a);
	char *sig_path_b = rz_str_newf("%s.sig", tmp_b);
	const char *base_a = rz_file_basename(tmp_a);
	char *expected_stem_a = rz_str_dup(base_a);
	free(tmp_a);
	free(tmp_b);
	mu_assert_notnull(sig_path_a, "sig_path_a");
	mu_assert_notnull(sig_path_b, "sig_path_b");
	mu_assert_notnull(expected_stem_a, "expected_stem_a");

	ut64 len_a = rz_buf_size(sb_a);
	ut64 len_b = rz_buf_size(sb_b);
	ut8 *raw_a = malloc(len_a);
	ut8 *raw_b = malloc(len_b);
	mu_assert_notnull(raw_a, "raw_a");
	mu_assert_notnull(raw_b, "raw_b");
	mu_assert_eq(rz_buf_read_at(sb_a, 0, raw_a, len_a), (st64)len_a, "read raw_a");
	mu_assert_eq(rz_buf_read_at(sb_b, 0, raw_b, len_b), (st64)len_b, "read raw_b");
	mu_assert_true(rz_file_dump(sig_path_a, raw_a, (int)len_a, false), "dump sig_a");
	mu_assert_true(rz_file_dump(sig_path_b, raw_b, (int)len_b, false), "dump sig_b");
	free(raw_a);
	free(raw_b);
	rz_buf_free(sb_a);
	rz_buf_free(sb_b);
	rz_sign_flirt_node_free(node_a);
	rz_sign_flirt_node_free(node_b);
	rz_buf_free(pb_a);
	rz_buf_free(pb_b);

	ut8 mem[0x100];
	memset(mem, 0x90, sizeof(mem));
	static const ut8 p55[] = { 0x55, 0x48, 0x89, 0xe5 };
	static const ut8 p41[] = { 0x41, 0x57, 0x41, 0x56 };
	// 0x00: primary (untagged) + 0x20: secondary (pre-tagged is_lib -> skipped)
	memcpy(mem + 0x00, p55, sizeof(p55));
	mem[0x1f] = 0xc3;
	mem[0x3f] = 0xc3;
	// 0x40: primary (untagged) + 0x60: secondary (untagged -> matched & tagged)
	memcpy(mem + 0x40, p55, sizeof(p55));
	mem[0x5f] = 0xc3;
	mem[0x7f] = 0xc3;
	// 0x80: RZ_ANALYSIS_FCN_TYPE_SYM function -> marked is_lib, skipped on second apply
	memcpy(mem + 0x80, p41, sizeof(p41));
	mem[0x9f] = 0xc3;
	// 0xa0: pre-tagged is_lib primary -> skipped
	memcpy(mem + 0xa0, p41, sizeof(p41));
	mem[0xbf] = 0xc3;

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://256", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://256");
	rz_core_bin_load(core, "malloc://256", 0);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	mu_assert_true(rz_io_write_at(core->io, 0, mem, sizeof(mem)), "write mem");

	const struct {
		ut64 addr;
		const char *name;
		RzAnalysisFcnType type;
		bool pre_lib;
	} defs[] = {
		{ 0x00, "fcn.00000000", RZ_ANALYSIS_FCN_TYPE_FCN, false },
		{ 0x20, "custom_sec_lib", RZ_ANALYSIS_FCN_TYPE_FCN, true },
		{ 0x40, "fcn.00000040", RZ_ANALYSIS_FCN_TYPE_FCN, false },
		{ 0x60, "fcn.00000060", RZ_ANALYSIS_FCN_TYPE_FCN, false },
		{ 0x80, "sym.entry_lib", RZ_ANALYSIS_FCN_TYPE_SYM, false },
		{ 0xa0, "custom_prim_lib", RZ_ANALYSIS_FCN_TYPE_FCN, true },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(defs); i++) {
		RzAnalysisFunction *f = rz_analysis_create_function(core->analysis, defs[i].name, defs[i].addr, defs[i].type);
		RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, defs[i].addr, 0x20);
		mu_assert_notnull(f, "create fcn");
		mu_assert_notnull(bb, "create bb");
		rz_analysis_function_add_block(f, bb);
		rz_analysis_block_unref(bb);
		if (defs[i].pre_lib) {
			rz_analysis_function_set_lib(f, true, "prior-lib");
		}
	}

	mu_assert_true(rz_sign_flirt_apply(core->analysis, sig_path_a, RZ_FLIRT_SIG_ARCH_386), "apply sig_a");

	RzAnalysisFunction *f0 = rz_analysis_get_function_at(core->analysis, 0x00);
	RzAnalysisFunction *f20 = rz_analysis_get_function_at(core->analysis, 0x20);
	RzAnalysisFunction *f40 = rz_analysis_get_function_at(core->analysis, 0x40);
	RzAnalysisFunction *f60 = rz_analysis_get_function_at(core->analysis, 0x60);
	RzAnalysisFunction *f80 = rz_analysis_get_function_at(core->analysis, 0x80);
	RzAnalysisFunction *fa0 = rz_analysis_get_function_at(core->analysis, 0xa0);

	mu_assert_streq(f0->name, "flirt.prim_a", "primary matched");
	mu_assert_true(f0->is_lib, "primary marked is_lib");
	mu_assert_streq(f0->lib_name, expected_stem_a, "primary lib_name stem");

	mu_assert_streq(f20->name, "custom_sec_lib", "pre-tagged secondary skipped");
	mu_assert_true(f20->is_lib, "pre-tagged secondary stays is_lib");
	mu_assert_streq(f20->lib_name, "prior-lib", "pre-tagged secondary keeps lib_name");

	mu_assert_streq(f40->name, "flirt.prim_a_1", "second primary matched");
	mu_assert_true(f40->is_lib, "second primary marked is_lib");
	mu_assert_streq(f60->name, "flirt.sec_a", "untagged secondary matched");
	mu_assert_true(f60->is_lib, "untagged secondary marked is_lib");
	mu_assert_streq(f60->lib_name, expected_stem_a, "untagged secondary lib_name stem");

	mu_assert_streq(f80->name, "sym.entry_lib", "SYM function keeps symbol name");
	mu_assert_true(f80->is_lib, "SYM function marked is_lib");
	mu_assert_streq(f80->lib_name, expected_stem_a, "SYM function records lib_name");

	mu_assert_streq(fa0->name, "custom_prim_lib", "pre-tagged primary skipped");
	mu_assert_streq(fa0->lib_name, "prior-lib", "pre-tagged primary keeps lib_name");

	// Second streaming apply must skip f80 because is_lib == true (even though name != "flirt.*").
	mu_assert_true(rz_sign_flirt_apply(core->analysis, sig_path_b, RZ_FLIRT_SIG_ARCH_386), "apply sig_b");
	mu_assert_streq(f80->name, "sym.entry_lib", "SYM function still untouched");
	mu_assert_streq(f80->lib_name, expected_stem_a, "SYM function was skipped on re-apply");
	mu_assert_null(rz_flag_get(core->flags, "flirt.sym_match_b"), "no second FLIRT flag created for skipped SYM");

	rz_file_rm(sig_path_a);
	rz_file_rm(sig_path_b);
	free(sig_path_a);
	free(sig_path_b);
	free(expected_stem_a);
	rz_core_free(core);
	mu_end;
}

bool test_flirt_sig_stream_versions_64bit_mask_and_multilevel(void) {
	// Part 1: v5 (uncompressed + raw-deflated), v7 (uncompressed + deflated), and v9 (uncompressed + deflated)
	// streaming parity with CRC + tail-byte discrimination.
	const char *ver_pat =
		"554889E590909090909090909090909090909090909090909090909090909090 04 AD0D 0050 :0000 ver_tail_a AA\n"
		"554889E590909090909090909090909090909090909090909090909090909090 04 AD0D 0050 :0000 ver_tail_b BB\n"
		"41574156909090909090909090909090909090909090909090909090909090C3 00 0000 0020 :0000 ver_plain\n"
		"---\n";
	RzBuffer *vpat_buf = rz_buf_new_with_string(ver_pat);
	mu_assert_notnull(vpat_buf, "vpat_buf");
	RzFlirtNode *vnode = rz_sign_flirt_parse_string_pattern_from_buffer(vpat_buf, RZ_FLIRT_NODE_OPTIMIZE_NORMAL, NULL);
	mu_assert_notnull(vnode, "vnode");

	const struct {
		ut8 version;
		bool deflate;
		bool raw_v5_deflate;
	} cases[] = {
		{ 5, false, false },
		{ 5, false, true },
		{ 7, false, false },
		{ 7, true, false },
		{ 9, false, false },
		{ 9, true, false },
	};
	for (size_t c = 0; c < RZ_ARRAY_SIZE(cases); c++) {
		RzBuffer *sig_buf = rz_buf_new_empty(0);
		mu_assert_notnull(sig_buf, "sig_buf");
		RzFlirtCompressedOptions opts = {
			.version = cases[c].version,
			.arch = RZ_FLIRT_SIG_ARCH_386,
			.file = RZ_FLIRT_SIG_FILE_ALL,
			.os = RZ_FLIRT_SIG_OS_ALL,
			.app = RZ_FLIRT_SIG_APP_ALL,
			.deflate = cases[c].deflate,
			.libname = "vertest",
		};
		mu_assert_true(rz_sign_flirt_write_compressed_pattern_to_buffer(vnode, sig_buf, &opts), "write ver sig");
		if (cases[c].raw_v5_deflate) {
			// Build a raw-deflate v5 sig (IDASIG_FEATURE_COMPRESSED + wbits=-15) to exercise v5 inflate path.
			const size_t v5_hdr_len = 37 + strlen("vertest");
			ut64 total = rz_buf_size(sig_buf);
			mu_assert_true(total > v5_hdr_len, "v5 sig has body");
			ut8 *hdr = malloc(v5_hdr_len);
			ut8 *plain_body = malloc(total - v5_hdr_len);
			mu_assert_notnull(hdr, "hdr");
			mu_assert_notnull(plain_body, "plain_body");
			mu_assert_eq(rz_buf_read_at(sig_buf, 0, hdr, v5_hdr_len), (st64)v5_hdr_len, "read v5 hdr");
			mu_assert_eq(rz_buf_read_at(sig_buf, v5_hdr_len, plain_body, total - v5_hdr_len),
				(st64)(total - v5_hdr_len), "read v5 body");
			// features field at offset 16..17 (LE): IDASIG_FEATURE_COMPRESSED = 0x10
			hdr[16] |= 0x10;
			RzBuffer *src_body = rz_buf_new_with_bytes(plain_body, total - v5_hdr_len);
			RzBuffer *comp_sig = rz_buf_new_empty(0);
			mu_assert_notnull(src_body, "src_body");
			mu_assert_notnull(comp_sig, "comp_sig");
			mu_assert_true(rz_buf_append_bytes(comp_sig, hdr, v5_hdr_len), "append v5 hdr");
			mu_assert_true(rz_deflatew_buf(src_body, comp_sig, 1ull << 16, NULL, -15), "raw deflate v5 body");
			free(hdr);
			free(plain_body);
			rz_buf_free(src_body);
			rz_buf_free(sig_buf);
			sig_buf = comp_sig;
		}

		ut64 sig_len = rz_buf_size(sig_buf);
		ut8 *sig_bytes = malloc(sig_len);
		mu_assert_notnull(sig_bytes, "sig_bytes");
		mu_assert_eq(rz_buf_read_at(sig_buf, 0, sig_bytes, sig_len), (st64)sig_len, "read ver sig");
		rz_buf_free(sig_buf);

		char *tmp = rz_file_temp("rz_test_flirt_ver");
		mu_assert_notnull(tmp, "tmp");
		char *sig_path = rz_str_newf("%s.sig", tmp);
		free(tmp);
		mu_assert_notnull(sig_path, "sig_path");
		mu_assert_true(rz_file_dump(sig_path, sig_bytes, (int)sig_len, false), "dump ver sig");
		free(sig_bytes);

		ut8 mem[0x100];
		memset(mem, 0x90, sizeof(mem));
		static const ut8 p55[] = { 0x55, 0x48, 0x89, 0xe5 };
		static const ut8 p41[] = { 0x41, 0x57, 0x41, 0x56 };
		static const ut8 crc1[] = { 0x11, 0x22, 0x33, 0x44 };
		memcpy(mem, p55, sizeof(p55));
		memcpy(mem + 32, crc1, sizeof(crc1));
		mem[32 + 4] = 0xBB;
		memcpy(mem + 0x80, p41, sizeof(p41));
		mem[0x80 + 31] = 0xc3;

		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		RzCoreFile *cf = rz_core_file_open(core, "malloc://256", RZ_PERM_RWX, 0);
		mu_assert_notnull(cf, "open malloc://256");
		rz_core_bin_load(core, "malloc://256", 0);
		mu_assert_true(rz_io_write_at(core->io, 0, mem, sizeof(mem)), "write mem");

		RzAnalysisFunction *f0 = rz_analysis_create_function(core->analysis, "fcn.00000000", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
		RzAnalysisBlock *b0 = rz_analysis_create_block(core->analysis, 0, 0x50);
		mu_assert_notnull(f0, "f0");
		mu_assert_notnull(b0, "b0");
		rz_analysis_function_add_block(f0, b0);
		rz_analysis_block_unref(b0);

		RzAnalysisFunction *f1 = rz_analysis_create_function(core->analysis, "fcn.00000080", 0x80, RZ_ANALYSIS_FCN_TYPE_FCN);
		RzAnalysisBlock *b1 = rz_analysis_create_block(core->analysis, 0x80, 0x20);
		mu_assert_notnull(f1, "f1");
		mu_assert_notnull(b1, "b1");
		rz_analysis_function_add_block(f1, b1);
		rz_analysis_block_unref(b1);

		mu_assert_true(rz_sign_flirt_apply(core->analysis, sig_path, RZ_FLIRT_SIG_ARCH_386), "apply ver sig");
		mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0)->name, "flirt.ver_tail_b", "ver tail_b matched");
		mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x80)->name, "flirt.ver_plain", "ver plain matched");
		mu_assert_true(rz_analysis_get_function_at(core->analysis, 0)->is_lib, "ver match marked is_lib");

		rz_file_rm(sig_path);
		free(sig_path);
		rz_core_free(core);
	}
	rz_sign_flirt_node_free(vnode);
	rz_buf_free(vpat_buf);

	// Part 2: len == 64 (> 32) node pattern with asymmetric 64-bit variant_mask (hi != lo)
	// AND multi-level tree (depth >= 2, buf_idx > 64) with 3 consecutive same-crc_length CRC groups.
	ut8 fn_mask64_ok[0x80];
	ut8 fn_mask64_bad[0x80];
	ut8 fn_deep_ok[0x80];
	for (size_t i = 0; i < sizeof(fn_mask64_ok); i++) {
		fn_mask64_ok[i] = (ut8)(0x10 + i);
		fn_mask64_bad[i] = (ut8)(0x10 + i);
		fn_deep_ok[i] = (ut8)(0x60 + (i & 0x3f));
	}
	// Mutate wildcarded positions (5, 31, 32, 63) in fn_mask64_ok -> must STILL match!
	fn_mask64_ok[5] ^= 0xff;
	fn_mask64_ok[31] ^= 0xff;
	fn_mask64_ok[32] ^= 0xff;
	fn_mask64_ok[63] ^= 0xff;
	// Mutate non-wildcarded byte 40 in fn_mask64_bad -> must NOT match!
	fn_mask64_bad[40] ^= 0x01;
	// Distinct first byte for deep tree function (0x77)
	fn_deep_ok[0] = 0x77;
	ut16 deep_crc = test_flirt_crc16(fn_deep_ok + 32, 48);

	// Variant mask for 64-byte node: bits for j=5 (bit 58 -> hi bit 26), j=31 (bit 32 -> hi bit 0),
	// j=32 (bit 31 -> lo bit 31), j=63 (bit 0 -> lo bit 0).
	const ut32 mask_hi = (1U << 26) | 1U;
	const ut32 mask_lo = (1U << 31) | 1U;
	const ut64 expected_mask64 = ((ut64)mask_hi << 32) | (ut64)mask_lo;

	RzBuffer *sig_buf = rz_buf_new_empty(0);
	mu_assert_notnull(sig_buf, "sig_buf 64+deep");
	mu_assert_true(test_flirt_append_v10_hdr(sig_buf, "mask64deep", 2), "append hdr");

	// Root: 2 children (child 0 = 64-byte node with 64-bit mask; child 1 = 3-level tree past buf_idx=64)
	ut8 root_children = 2;
	mu_assert_true(rz_buf_append_bytes(sig_buf, &root_children, 1), "root_children");

	// Child 0: len=64, 64-bit variant_mask=(mask_hi, mask_lo)
	ut8 len64 = 64;
	mu_assert_true(rz_buf_append_bytes(sig_buf, &len64, 1), "len64");
	mu_assert_true(test_flirt_append_vle32(sig_buf, mask_hi), "mask_hi");
	mu_assert_true(test_flirt_append_vle32(sig_buf, mask_lo), "mask_lo");
	for (ut8 j = 0; j < 64; j++) {
		ut64 bit = 1ULL << (63 - j);
		if (!(expected_mask64 & bit)) {
			ut8 b = (ut8)(0x10 + j);
			mu_assert_true(rz_buf_append_bytes(sig_buf, &b, 1), "pat64 byte");
		}
	}
	const ut8 leaf64[] = {
		0x00, // leaf
		0x00,
		0x00,
		0x00, // crc_len=0, crc=0
		0x40, // module_len=0x40
		0x00, // offset=0
		'm',
		'a',
		's',
		'k',
		'6',
		'4',
		'_',
		'f',
		'n',
		0x00, // flags=0
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, leaf64, sizeof(leaf64)), "leaf64");

	// Child 1 (depth 0 -> depth 1 -> depth 2 -> depth 3 leaf):
	//   depth 0: len=36 (buf_idx 0..36), variant_mask=0 (hi=0, lo=0)
	//   depth 1: 2 children:
	//     - child 1a (unmatched sibling skipped): len=4, bytes=DE AD BE EF, leaf
	//     - child 1b: len=32 (buf_idx 36..68, crosses 64B prefix cache!), variant_mask=0
	//   depth 2: len=16 (buf_idx 68..84, > 64B!), variant_mask=0
	//   depth 3 leaf: 3 consecutive CRC groups all with crc_length=48 (exercises per-leaf CRC16 cache!),
	//     group 1 & 2 wrong CRC16, group 3 matches deep_crc -> "deep_multi_fn"
	ut8 len36 = 36;
	mu_assert_true(rz_buf_append_bytes(sig_buf, &len36, 1), "len36");
	mu_assert_true(test_flirt_append_vle32(sig_buf, 0), "mask36 hi");
	mu_assert_true(test_flirt_append_vle32(sig_buf, 0), "mask36 lo");
	mu_assert_true(rz_buf_append_bytes(sig_buf, fn_deep_ok, 36), "pat depth0");

	ut8 d1_children = 2;
	mu_assert_true(rz_buf_append_bytes(sig_buf, &d1_children, 1), "d1_children");
	// Unmatched sibling 1a
	const ut8 sib1a[] = {
		0x04, // len=4
		0x00, // mask=0
		0xde,
		0xad,
		0xbe,
		0xef,
		0x00, // leaf
		0x00,
		0x00,
		0x00,
		0x20,
		0x00,
		's',
		'k',
		'i',
		'p',
		'_',
		's',
		'i',
		'b',
		0x00,
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, sib1a, sizeof(sib1a)), "sib1a");
	// Matching child 1b: len=32 (buf_idx 36..68)
	ut8 len32 = 32;
	mu_assert_true(rz_buf_append_bytes(sig_buf, &len32, 1), "len32");
	mu_assert_true(test_flirt_append_vle32(sig_buf, 0), "mask32");
	mu_assert_true(rz_buf_append_bytes(sig_buf, fn_deep_ok + 36, 32), "pat depth1");

	// Depth 2: 1 child, len=16 (buf_idx 68..84)
	ut8 d2_children = 1;
	ut8 len16 = 16;
	mu_assert_true(rz_buf_append_bytes(sig_buf, &d2_children, 1), "d2_children");
	mu_assert_true(rz_buf_append_bytes(sig_buf, &len16, 1), "len16");
	mu_assert_true(test_flirt_append_vle32(sig_buf, 0), "mask16");
	mu_assert_true(rz_buf_append_bytes(sig_buf, fn_deep_ok + 68, 16), "pat depth2");

	// Depth 3 leaf with 3 consecutive crc_length=48 groups
	const ut8 d3_leaf_hdr = 0;
	mu_assert_true(rz_buf_append_bytes(sig_buf, &d3_leaf_hdr, 1), "d3 leaf");
	const ut16 wrong_crc1 = (ut16)(deep_crc ^ 0x0001);
	const ut16 wrong_crc2 = (ut16)(deep_crc ^ 0x0002);
	const ut8 d3_groups[] = {
		// Group 1 (miss, populates cached_crc_len=48)
		48,
		(ut8)(wrong_crc1 >> 8),
		(ut8)(wrong_crc1 & 0xff),
		0x70,
		0x00,
		'm',
		'i',
		's',
		's',
		'1',
		0x10,
		// Group 2 (miss, hits cached_crc_len=48)
		48,
		(ut8)(wrong_crc2 >> 8),
		(ut8)(wrong_crc2 & 0xff),
		0x70,
		0x00,
		'm',
		'i',
		's',
		's',
		'2',
		0x10,
		// Group 3 (match, hits cached_crc_len=48)
		48,
		(ut8)(deep_crc >> 8),
		(ut8)(deep_crc & 0xff),
		0x70,
		0x00,
		'd',
		'e',
		'e',
		'p',
		'_',
		'm',
		'u',
		'l',
		't',
		'i',
		'_',
		'f',
		'n',
		0x00,
	};
	mu_assert_true(rz_buf_append_bytes(sig_buf, d3_groups, sizeof(d3_groups)), "d3_groups");

	// Verify full-trie parser decodes the exact 64-bit variant_mask (ordered hi then lo).
	rz_buf_seek(sig_buf, 0, RZ_BUF_SET);
	RzFlirtNode *parsed = rz_sign_flirt_parse_compressed_pattern_from_buffer(sig_buf, RZ_FLIRT_SIG_ARCH_386, NULL);
	mu_assert_notnull(parsed, "parse 64bit+deep sig");
	mu_assert_notnull(parsed->child_list, "parsed child_list");
	RzFlirtNode *child0 = rz_list_first_val(parsed->child_list);
	mu_assert_notnull(child0, "child0");
	mu_assert_eq(child0->length, 64, "child0 length == 64");
	mu_assert_eq(child0->variant_mask, expected_mask64, "64-bit variant_mask preserves hi/lo order");
	rz_sign_flirt_node_free(parsed);

	ut64 sig_len = rz_buf_size(sig_buf);
	ut8 *sig_bytes = malloc(sig_len);
	mu_assert_notnull(sig_bytes, "sig_bytes");
	mu_assert_eq(rz_buf_read_at(sig_buf, 0, sig_bytes, sig_len), (st64)sig_len, "read sig");
	rz_buf_free(sig_buf);

	char *tmp = rz_file_temp("rz_test_flirt_mask64_deep");
	mu_assert_notnull(tmp, "tmp");
	char *sig_path = rz_str_newf("%s.sig", tmp);
	free(tmp);
	mu_assert_notnull(sig_path, "sig_path");
	mu_assert_true(rz_file_dump(sig_path, sig_bytes, (int)sig_len, false), "dump sig");
	free(sig_bytes);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://0x200");
	rz_core_bin_load(core, "malloc://0x200", 0);
	mu_assert_true(rz_io_write_at(core->io, 0x000, fn_mask64_ok, sizeof(fn_mask64_ok)), "write fn_mask64_ok");
	mu_assert_true(rz_io_write_at(core->io, 0x080, fn_mask64_bad, sizeof(fn_mask64_bad)), "write fn_mask64_bad");
	mu_assert_true(rz_io_write_at(core->io, 0x100, fn_deep_ok, sizeof(fn_deep_ok)), "write fn_deep_ok");

	const struct {
		ut64 addr;
		const char *name;
	} fdefs[] = {
		{ 0x000, "fcn.00000000" },
		{ 0x080, "fcn.00000080" },
		{ 0x100, "fcn.00000100" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fdefs); i++) {
		RzAnalysisFunction *f = rz_analysis_create_function(core->analysis, fdefs[i].name, fdefs[i].addr, RZ_ANALYSIS_FCN_TYPE_FCN);
		RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, fdefs[i].addr, 0x80);
		mu_assert_notnull(f, "create f");
		mu_assert_notnull(bb, "create bb");
		rz_analysis_function_add_block(f, bb);
		rz_analysis_block_unref(bb);
	}

	mu_assert_true(rz_sign_flirt_apply(core->analysis, sig_path, RZ_FLIRT_SIG_ARCH_386), "apply mask64+deep sig");
	mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x000)->name, "flirt.mask64_fn",
		"64-byte node with 64-bit variant_mask matched");
	mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x080)->name, "fcn.00000080",
		"64-byte node rejected mismatch in low 32-bit half");
	mu_assert_streq(rz_analysis_get_function_at(core->analysis, 0x100)->name, "flirt.deep_multi_fn",
		"multi-level (depth >= 2, buf_idx > 64) tree with cached CRC16 matched");

	rz_file_rm(sig_path);
	free(sig_path);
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
	mu_run_test(test_flirt_sig_stream_apply_parity);
	mu_run_test(test_flirt_sig_stream_apply_truncated);
	mu_run_test(test_flirt_sig_stream_long_name_and_empty_cands);
	mu_run_test(test_flirt_sig_stream_skip_unmapped_and_distant_tail);
	mu_run_test(test_flirt_sig_stream_root_leaf);
	mu_run_test(test_flirt_sig_stream_partial_mapped_window);
	mu_run_test(test_flirt_sig_stream_is_lib_and_sym_skip);
	mu_run_test(test_flirt_sig_stream_versions_64bit_mask_and_multilevel);
	return tests_passed != tests_run;
}

mu_main(all_tests)
