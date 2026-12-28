// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_egg.h>
#include <rz_util.h>
#include <rz_util/rz_subprocess.h>
#if HAVE_SIGACTION
#include <signal.h>
#endif
#include "minunit.h"

static void rm_dir_tree(const char *dir) {
	if (!dir || !rz_file_is_directory(dir)) {
		return;
	}
	RzList *files = rz_sys_dir(dir);
	if (files) {
		RzListIter *it;
		char *entry;
		rz_list_foreach (files, it, entry) {
			if (RZ_STR_EQ(entry, ".") || RZ_STR_EQ(entry, "..")) {
				continue;
			}
			char *full = rz_file_path_join(dir, entry);
			if (full) {
				rz_file_rm(full);
				free(full);
			}
		}
		rz_list_free(files);
	}
	rz_file_rm(dir);
}

static char *make_temp_dir(const char *tag) {
	char *base = rz_file_tmpdir();
	if (!base) {
		return NULL;
	}
	char *dir = rz_str_newf("%s" RZ_SYS_DIR "rz_egg_exp_%s_%d", base, tag, rz_sys_getpid());
	free(base);
	if (!dir) {
		return NULL;
	}
	rm_dir_tree(dir);
	rz_sys_mkdirp(dir);
	return dir;
}

#if (defined(__x86_64__) || defined(__aarch64__)) && !defined(_WIN32)
static char *run_binary_capture(const char *exe, const char **args, size_t n_args, int *out_rc) {
#if HAVE_SIGACTION
	struct sigaction old_sigchld;
	int saved_sigchld = sigaction(SIGCHLD, NULL, &old_sigchld);
#endif
	if (!rz_subprocess_init()) {
#if HAVE_SIGACTION
		if (saved_sigchld == 0) {
			sigaction(SIGCHLD, &old_sigchld, NULL);
		}
#endif
		return NULL;
	}
	RzSubprocess *proc = rz_subprocess_start(exe, args, n_args, NULL, NULL, 0);
	if (!proc) {
		rz_subprocess_fini();
#if HAVE_SIGACTION
		if (saved_sigchld == 0) {
			sigaction(SIGCHLD, &old_sigchld, NULL);
		}
#endif
		return NULL;
	}
	rz_subprocess_wait(proc, UT64_MAX);
	RzSubprocessOutput *out = rz_subprocess_drain(proc);
	char *stdout_str = NULL;
	if (out) {
		if (out_rc) {
			*out_rc = out->ret;
		}
		if (out->out && out->out_len > 0) {
			stdout_str = rz_str_ndup((const char *)out->out, (size_t)out->out_len);
		} else {
			stdout_str = rz_str_dup("");
		}
	}
	rz_subprocess_output_free(out);
	rz_subprocess_free(proc);
	rz_subprocess_fini();
#if HAVE_SIGACTION
	if (saved_sigchld == 0) {
		sigaction(SIGCHLD, &old_sigchld, NULL);
	}
#endif
	return stdout_str;
}
#endif

#if defined(__x86_64__) && !defined(_WIN32)
static bool compile_and_run_c_caller(const char *dir, const char *name, const char *src, const char *lib_path, char **out_stdout) {
	char *c_path = rz_str_newf("%s" RZ_SYS_DIR "%s.c", dir, name);
	char *bin_path = rz_str_newf("%s" RZ_SYS_DIR "%s", dir, name);
	bool ok = false;
	if (c_path && bin_path && rz_file_dump(c_path, (const ut8 *)src, (int)strlen(src), false)) {
		const char *cc_args[] = { "-I", dir, c_path, lib_path, "-o", bin_path };
		int rc = -1;
		char *cc_out = run_binary_capture("cc", cc_args, RZ_ARRAY_SIZE(cc_args), &rc);
		free(cc_out);
		if (rc == 0) {
			rc = -1;
			*out_stdout = run_binary_capture(bin_path, NULL, 0, &rc);
			ok = (rc == 0 && *out_stdout != NULL);
		}
	}
	free(c_path);
	free(bin_path);
	return ok;
}
#endif

static bool test_egg_export_multiarch_codegen(void) {
	static const ut8 x86_32_code[] = { 0x89, 0xf8, 0x01, 0xf0, 0xc3 };
	static const ut8 arm32_code[] = { 0x01, 0x00, 0x80, 0xe0, 0x1e, 0xff, 0x2f, 0xe1 };
	static const ut8 arm64_code[] = { 0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6 };

	static const RzEggExportReg regs_x86[] = { { "edi", 0x11 }, { "%esi", 0x22 } };
	static const RzEggExportReg regs_arm32[] = { { "r0", 3 }, { "r1", 4 } };
	static const RzEggExportReg regs_arm64[] = { { "x0", 0x100 }, { "x1", 0x200 } };

	static const struct {
		const char *tag;
		const char *arch;
		int bits;
		const char *sig;
		const char *sym;
		const ut8 *code;
		size_t code_sz;
		const RzEggExportReg *regs;
		size_t n_regs;
		const char *reg_file;
		const char *asm_needle1;
		const char *asm_needle2;
		const char *hdr_needle;
		const char *main_needle;
	} cases[] = {
		{
			"x86_32",
			"i386",
			32,
			"bare_x86_fn",
			"bare_x86_fn",
			x86_32_code,
			sizeof(x86_32_code),
			regs_x86,
			RZ_ARRAY_SIZE(regs_x86),
			NULL,
			"subl $12, %esp",
			"movl 32(%esp), %eax",
			"extern uint32_t bare_x86_fn(void);",
			"(uint32_t)0x11ULL",
		},
		{
			"arm32",
			"arm",
			32,
			"uint32_t arm_add(uint32_t a, uint32_t b)",
			"arm_add",
			arm32_code,
			sizeof(arm32_code),
			regs_arm32,
			RZ_ARRAY_SIZE(regs_arm32),
			NULL,
			".arm\n",
			"push {r3, r4-r11, lr}",
			"#include <stdbool.h>\n",
			NULL,
		},
		{
			"thumb",
			"arm",
			16,
			"void *thumb_ptr(const uint8_t *p)",
			"thumb_ptr",
			arm32_code,
			sizeof(arm32_code),
			regs_arm32,
			RZ_ARRAY_SIZE(regs_arm32),
			NULL,
			".thumb\n",
			".thumb_func\n",
			"extern void *thumb_ptr(const uint8_t *p);",
			NULL,
		},
		{
			"arm64",
			"arm",
			64,
			"void arm64_void(void)",
			"arm64_void",
			arm64_code,
			sizeof(arm64_code),
			regs_arm64,
			RZ_ARRAY_SIZE(regs_arm64),
			"/tmp/arm64\"regs\\state\n\r\t\x01"
			"a.txt",
			"stp x29, x30, [sp, #-96]!",
			"bl RZ_SYM(arm64_void)",
			"extern void arm64_void(void);",
			"\"/tmp/arm64\\\"regs\\\\state\\n\\r\\t\\001a.txt\"",
		},
		{
			"amd64",
			"amd64",
			64,
			"extern uint64_t x64_fn(uint64_t a)",
			"x64_fn",
			x86_32_code,
			sizeof(x86_32_code),
			NULL,
			0,
			NULL,
			".text\n",
			"subq $40, %rsp",
			"extern uint64_t x64_fn(uint64_t a);",
			NULL,
		},
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		char *dir = make_temp_dir(cases[i].tag);
		mu_assert_notnull(dir, "temp dir");
		RzEggExportChunk ch = { .addr = 0x1000, .bytes = cases[i].code, .size = cases[i].code_sz };
		RzEggExportConfig cfg = {
			.arch = cases[i].arch,
			.bits = cases[i].bits,
			.signature = cases[i].sig,
			.chunks = &ch,
			.n_chunks = 1,
			.regs = cases[i].regs,
			.n_regs = cases[i].n_regs,
			.reg_file = cases[i].reg_file,
			.out_dir = dir,
			.compile = false,
		};
		RzEggExportResult *res = rz_egg_export_runnable(&cfg);
		if (!res) {
			rm_dir_tree(dir);
			free(dir);
		}
		mu_assert_notnull(res, cases[i].tag);
		mu_assert_streq(res->symbol, cases[i].sym, "parsed symbol");
		mu_assert_eq(res->total_bytes, cases[i].code_sz, "total bytes");
		char *asm_txt = rz_file_slurp(res->asm_path, NULL);
		char *hdr_txt = rz_file_slurp(res->header_path, NULL);
		char *main_txt = rz_file_slurp(res->main_path, NULL);
		mu_assert_notnull(asm_txt, "asm slurp");
		mu_assert_notnull(hdr_txt, "hdr slurp");
		mu_assert_notnull(main_txt, "main slurp");
		mu_assert_true(strstr(asm_txt, cases[i].asm_needle1) != NULL, cases[i].asm_needle1);
		mu_assert_true(strstr(asm_txt, cases[i].asm_needle2) != NULL, cases[i].asm_needle2);
		mu_assert_true(strstr(hdr_txt, cases[i].hdr_needle) != NULL, cases[i].hdr_needle);
		mu_assert_null(strstr(hdr_txt, "extern extern"), "no duplicate extern");
		if (cases[i].main_needle) {
			mu_assert_true(strstr(main_txt, cases[i].main_needle) != NULL, cases[i].main_needle);
		}
		free(asm_txt);
		free(hdr_txt);
		free(main_txt);
		rz_egg_export_result_free(res);
		rm_dir_tree(dir);
		free(dir);
	}
	mu_end;
}

static bool test_egg_export_validation_errors(void) {
	char *dir = make_temp_dir("errors");
	static const ut8 ret_op[] = { 0xc3 };
	RzEggExportChunk ch = { .addr = 0x1000, .bytes = ret_op, .size = sizeof(ret_op) };
	RzEggExportChunk empty_ch = { .addr = 0x1000, .bytes = ret_op, .size = 0 };

	RzEggExportConfig cfg = {
		.arch = "x86",
		.bits = 64,
		.signature = "uint64_t ok_fn(void)",
		.chunks = &ch,
		.n_chunks = 1,
		.out_dir = dir,
		.compile = false,
	};

	cfg.out_dir = "";
	mu_assert_null(rz_egg_export_runnable(&cfg), "empty out_dir rejected");
	cfg.out_dir = dir;
	cfg.n_chunks = 0;
	mu_assert_null(rz_egg_export_runnable(&cfg), "zero chunks rejected");
	cfg.n_chunks = 1;
	cfg.chunks = &empty_ch;
	mu_assert_null(rz_egg_export_runnable(&cfg), "empty chunk rejected");
	RzEggExportChunk ovf_chunks[] = {
		{ .addr = 0x1000, .bytes = ret_op, .size = SIZE_MAX },
		{ .addr = 0x2000, .bytes = ret_op, .size = 1 },
	};
	cfg.chunks = ovf_chunks;
	cfg.n_chunks = RZ_ARRAY_SIZE(ovf_chunks);
	mu_assert_null(rz_egg_export_runnable(&cfg), "chunk size overflow rejected");
	cfg.chunks = &ch;
	cfg.n_chunks = 1;

	static const struct {
		const char *arch;
		int bits;
	} bad_arches[] = { { "", 64 }, { "mips", 32 }, { "x86", 16 }, { "arm", 128 } };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad_arches); i++) {
		cfg.arch = bad_arches[i].arch;
		cfg.bits = bad_arches[i].bits;
		mu_assert_null(rz_egg_export_runnable(&cfg), "unsupported arch/bits rejected");
	}
	cfg.arch = "arm64";
	cfg.bits = 64;

	const char *bad_sigs[] = {
		"",
		"   ",
		"uint64_t f(void); evil",
		"uint64_t f(void)\n",
		"123bad",
		"bad-name",
		"uint64_t f(void",
		"uint64_t f(void) trailing",
		"int (*)(int)",
		"no_return_type(void)",
		"extern no_return_type(void)",
		"extern bare_sym",
		"int 9bad (void)",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad_sigs); i++) {
		cfg.signature = bad_sigs[i];
		mu_assert_null(rz_egg_export_runnable(&cfg), "invalid signature rejected");
	}
	cfg.signature = "uint64_t ok_fn (void)";

	RzEggExportReg bad_regs[] = { { "not_a_reg", 1 }, { "", 1 } };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad_regs); i++) {
		cfg.regs = &bad_regs[i];
		cfg.n_regs = 1;
		mu_assert_null(rz_egg_export_runnable(&cfg), "invalid register rejected");
	}
	cfg.regs = NULL;
	cfg.n_regs = 0;

	cfg.arch = "aarch64";
	cfg.bits = 0;
	RzEggExportResult *space_res = rz_egg_export_runnable(&cfg);
	mu_assert_notnull(space_res, "space before paren + aarch64 alias");
	mu_assert_streq(space_res->symbol, "ok_fn", "parsed symbol");
	rz_egg_export_result_free(space_res);

	char *blocker = rz_file_path_join(dir, "blocker_file");
	mu_assert_true(rz_file_dump(blocker, (const ut8 *)"x", 1, false), "blocker file");
	char *bad_out = rz_file_path_join(blocker, "subdir");
	cfg.out_dir = bad_out;
	mu_assert_null(rz_egg_export_runnable(&cfg), "uncreatable out_dir rejected");
	free(bad_out);
	free(blocker);
	cfg.out_dir = dir;

	cfg.arch = "x86_64";
	cfg.bits = 0;
	cfg.compile = true;
	cfg.cc = "   ";
	mu_assert_null(rz_egg_export_runnable(&cfg), "whitespace-only compiler fails cleanly");
	cfg.cc = "rz_nonexistent_compiler_xyz_999";
	mu_assert_null(rz_egg_export_runnable(&cfg), "missing compiler fails cleanly");
	cfg.cc = NULL;
	cfg.ar = "rz_nonexistent_archiver_xyz_999";
	mu_assert_null(rz_egg_export_runnable(&cfg), "missing archiver fails cleanly");
	cfg.ar = NULL;
	char *orig_cc = rz_sys_getenv("CC");
	rz_sys_setenv("CC", "rz_nonexistent_env_cc_999");
	mu_assert_null(rz_egg_export_runnable(&cfg), "CC env fallback honored");
	rz_sys_setenv("CC", orig_cc);
	free(orig_cc);

	rz_egg_export_result_free(NULL);
	rm_dir_tree(dir);
	free(dir);
	mu_end;
}

#if defined(__x86_64__) && !defined(_WIN32)
static bool test_egg_export_native_x86_64_e2e(void) {
	char *cc_path = rz_file_path("cc");
	char *ar_path = rz_file_path("ar");
	if (!cc_path || !ar_path) {
		free(cc_path);
		free(ar_path);
		mu_end;
	}
	free(cc_path);
	free(ar_path);

	char *dir = make_temp_dir("native_x64");
	mu_assert_notnull(dir, "temp dir native_x64");

	static const ut8 chunk0[] = { 0x48, 0x8d, 0x04, 0x77 }; // lea rax, [rdi + rsi*2]
	static const ut8 chunk1[] = { 0x48, 0x01, 0xd0, 0x48, 0x01, 0xd8, 0xc3 }; // add rax, rdx; add rax, rbx; ret
	RzEggExportChunk chunks[] = {
		{ .addr = 0x401000, .bytes = chunk0, .size = sizeof(chunk0) },
		{ .addr = 0x401040, .bytes = chunk1, .size = sizeof(chunk1) },
	};
	RzEggExportReg regs[] = { { "rdi", 10 }, { "rsi", 5 }, { "rdx", 7 }, { "rbx", 100 } };
	RzEggExportConfig cfg = {
		.arch = "x86",
		.bits = 64,
		.signature = "uint64_t mix_regs(uint64_t a, uint64_t b, uint64_t c)",
		.chunks = chunks,
		.n_chunks = RZ_ARRAY_SIZE(chunks),
		.regs = regs,
		.n_regs = RZ_ARRAY_SIZE(regs),
		.out_dir = dir,
		.cc = "env cc",
		.cflags = "-O1 -DRZ_TEST_TAG=\"hello world\"",
		.compile = true,
	};

#if HAVE_SIGACTION
	struct sigaction sa_before;
	mu_assert_eq(sigaction(SIGCHLD, NULL, &sa_before), 0, "query SIGCHLD before");
#endif
	RzEggExportResult *res = rz_egg_export_runnable(&cfg);
	if (!res) {
		rm_dir_tree(dir);
		free(dir);
	}
	mu_assert_notnull(res, "native x86-64 export+compile");
#if HAVE_SIGACTION
	struct sigaction sa_after;
	mu_assert_eq(sigaction(SIGCHLD, NULL, &sa_after), 0, "query SIGCHLD after");
	mu_assert_true(sa_after.sa_handler == sa_before.sa_handler, "SIGCHLD handler preserved");
#endif
	size_t lib_sz = 0;
	char *lib_data = rz_file_slurp(res->library_path, &lib_sz);
	mu_assert_true(lib_data && lib_sz >= 8 && !memcmp(lib_data, "!<arch>\n", 8), "valid ar header");
	free(lib_data);

	int rc = -1;
	char *out = run_binary_capture(res->binary_path, NULL, 0, &rc);
	mu_assert_eq(rc, 0, "inline run exit 0");
	mu_assert_streq(out, "0x7f\n", "inline register state result");
	free(out);

	char *reg_txt_path = rz_str_newf("%s" RZ_SYS_DIR "fuzz_regs.txt", dir);
	const char *reg_txt = "# fuzz input\n\n%rdi = 0x20\nRSI=0x10\nrdx=5\nrbx=1\n";
	mu_assert_true(rz_file_dump(reg_txt_path, (const ut8 *)reg_txt, (int)strlen(reg_txt), false), "write reg file");
	const char *run_args[] = { reg_txt_path };
	out = run_binary_capture(res->binary_path, run_args, 1, &rc);
	mu_assert_eq(rc, 0, "regfile run exit 0");
	mu_assert_streq(out, "0x46\n", "regfile result");
	free(out);

	char *reg_raw_path = rz_str_newf("%s" RZ_SYS_DIR "fuzz_regs.bin", dir);
	ut64 raw_gpr[14] = { [1] = 0x2, [3] = 0x10, [4] = 0x50, [5] = 0x100 };
	mu_assert_true(rz_file_dump(reg_raw_path, (const ut8 *)raw_gpr, (int)sizeof(raw_gpr), false), "write raw reg file");
	const char *raw_args[] = { "--raw", reg_raw_path };
	out = run_binary_capture(res->binary_path, raw_args, 2, &rc);
	mu_assert_eq(rc, 0, "raw regfile exit 0");
	mu_assert_streq(out, "0x1b2\n", "raw regfile result");
	free(out);

	cfg.reg_file = reg_txt_path;
	cfg.signature = "bool mix_regs_default(void)";
	RzEggExportResult *res_def = rz_egg_export_runnable(&cfg);
	mu_assert_notnull(res_def, "default regfile + bool header export+compile");
	out = run_binary_capture(res_def->binary_path, NULL, 0, &rc);
	mu_assert_eq(rc, 0, "default regfile exit 0");
	mu_assert_streq(out, "0x46\n", "default regfile result");
	free(out);
	rz_egg_export_result_free(res_def);

	static const ut8 add3_code[] = { 0x48, 0x8d, 0x04, 0x37, 0x48, 0x01, 0xd0, 0xc3 };
	RzEggExportChunk add3_ch = { .addr = 0x402000, .bytes = add3_code, .size = sizeof(add3_code) };
	RzEggExportConfig add3_cfg = {
		.arch = "x86",
		.bits = 64,
		.signature = "uint64_t add3(uint64_t a, uint64_t b, uint64_t c)",
		.chunks = &add3_ch,
		.n_chunks = 1,
		.out_dir = dir,
		.compile = true,
	};
	RzEggExportResult *add3_res = rz_egg_export_runnable(&add3_cfg);
	mu_assert_notnull(add3_res, "add3 static lib export");
	const char *caller_src =
		"#include <inttypes.h>\n#include <stdio.h>\n#include \"add3.h\"\n"
		"int main(void) { printf(\"0x%\" PRIx64 \"\\n\", add3(100, 200, 300)); return 0; }\n";
	mu_assert_true(compile_and_run_c_caller(dir, "caller", caller_src, add3_res->library_path, &out), "link+run caller");
	mu_assert_streq(out, "0x258\n", "direct C call to static library");
	free(out);
	rz_egg_export_result_free(add3_res);

	// Optional native x86-32 (-m32) execution verifying 16-byte stack alignment at call
	static const ut8 align32_code[] = { 0x8d, 0x44, 0x24, 0x04, 0x83, 0xe0, 0x0f, 0x01, 0xf8, 0xc3 };
	RzEggExportChunk align32_ch = { .addr = 0x4000, .bytes = align32_code, .size = sizeof(align32_code) };
	RzEggExportReg align32_regs[] = { { "edi", 0x30 } };
	RzEggExportConfig align32_cfg = {
		.arch = "x86",
		.bits = 32,
		.signature = "uint32_t x86_32_align_check(void)",
		.chunks = &align32_ch,
		.n_chunks = 1,
		.regs = align32_regs,
		.n_regs = 1,
		.cflags = "-m32",
		.out_dir = dir,
		.compile = true,
	};
	char *probe_c = rz_str_newf("%s" RZ_SYS_DIR "probe_m32.c", dir);
	char *probe_bin = rz_str_newf("%s" RZ_SYS_DIR "probe_m32", dir);
	if (rz_file_dump(probe_c, (const ut8 *)"int main(void){return 0;}\n", 26, false)) {
		const char *m32_args[] = { "-m32", probe_c, "-o", probe_bin };
		int m32_rc = -1;
		free(run_binary_capture("cc", m32_args, RZ_ARRAY_SIZE(m32_args), &m32_rc));
		if (m32_rc == 0) {
			RzEggExportResult *a32 = rz_egg_export_runnable(&align32_cfg);
			mu_assert_notnull(a32, "native -m32 export+compile");
			out = run_binary_capture(a32->binary_path, NULL, 0, &rc);
			mu_assert_eq(rc, 0, "native -m32 exit 0");
			mu_assert_streq(out, "0x30\n", "x86_32 16-byte stack alignment");
			free(out);
			rz_egg_export_result_free(a32);
		}
	}
	free(probe_c);
	free(probe_bin);
	free(reg_txt_path);
	free(reg_raw_path);
	rz_egg_export_result_free(res);
	rm_dir_tree(dir);
	free(dir);
	mu_end;
}
#elif defined(__aarch64__) && !defined(_WIN32)
static bool test_egg_export_native_arm64_e2e(void) {
	char *cc_path = rz_file_path("cc");
	char *ar_path = rz_file_path("ar");
	if (!cc_path || !ar_path) {
		free(cc_path);
		free(ar_path);
		mu_end;
	}
	free(cc_path);
	free(ar_path);

	char *dir = make_temp_dir("native_arm64");
	static const ut8 chunk0[] = { 0x00, 0x04, 0x01, 0x8b };
	static const ut8 chunk1[] = { 0x00, 0x00, 0x02, 0x8b, 0x00, 0x00, 0x13, 0x8b, 0xc0, 0x03, 0x5f, 0xd6 };
	RzEggExportChunk chunks[] = { { 0x401000, chunk0, sizeof(chunk0) }, { 0x401040, chunk1, sizeof(chunk1) } };
	RzEggExportReg regs[] = { { "x0", 10 }, { "x1", 5 }, { "x2", 7 }, { "x19", 100 } };
	RzEggExportConfig cfg = {
		.arch = "arm",
		.bits = 64,
		.signature = "bool mix_regs_arm64(uint64_t a)",
		.chunks = chunks,
		.n_chunks = 2,
		.regs = regs,
		.n_regs = 4,
		.out_dir = dir,
		.compile = true,
	};
	RzEggExportResult *res = rz_egg_export_runnable(&cfg);
	if (!res) {
		rm_dir_tree(dir);
		free(dir);
	}
	mu_assert_notnull(res, "native arm64 export+compile");
	int rc = -1;
	char *out = run_binary_capture(res->binary_path, NULL, 0, &rc);
	mu_assert_eq(rc, 0, "arm64 inline exit 0");
	mu_assert_streq(out, "0x7f\n", "arm64 inline result");
	free(out);
	rz_egg_export_result_free(res);
	rm_dir_tree(dir);
	free(dir);
	mu_end;
}
#endif

static int all_tests(void) {
	// Prevent LD_PRELOAD (e.g. liblsan.so) from propagating to external cc/ar subprocesses.
	char *orig_ld_preload = rz_sys_getenv("LD_PRELOAD");
	if (orig_ld_preload) {
		rz_sys_setenv("LD_PRELOAD", NULL);
	}
	mu_run_test(test_egg_export_multiarch_codegen);
	mu_run_test(test_egg_export_validation_errors);
#if defined(__x86_64__) && !defined(_WIN32)
	mu_run_test(test_egg_export_native_x86_64_e2e);
#elif defined(__aarch64__) && !defined(_WIN32)
	mu_run_test(test_egg_export_native_arm64_e2e);
#endif
	if (orig_ld_preload) {
		rz_sys_setenv("LD_PRELOAD", orig_ld_preload);
		free(orig_ld_preload);
	}
	return tests_passed != tests_run;
}

mu_main(all_tests)
