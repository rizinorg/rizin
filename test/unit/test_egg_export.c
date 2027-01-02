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
	static const ut8 s390x_code[] = { 0xa7, 0x18, 0x00, 0x00, 0xb9, 0x14, 0x00, 0x11, 0xb9, 0x04, 0x00, 0x21, 0x07, 0xfe };
	static const ut8 hex_code[] = { 0x00, 0x40, 0x00, 0x7f, 0x1e, 0xc0, 0x1e, 0x96 };

	static const RzEggExportReg regs_x86[] = { { "edi", 0x11 }, { "%esi", 0x22 } };
	static const RzEggExportReg regs_arm32[] = { { "r0", 3 }, { "r1", 4 } };
	static const RzEggExportReg regs_arm64[] = { { "x0", 0x100 }, { "x1", 0x200 } };
	static const RzEggExportReg regs_s390[] = { { "%r2", 0xdeadbeefULL }, { "r3", 0x1234 } };
	static const RzEggExportReg regs_hex[] = { { "r0", 0x42 }, { "r27", 0x99 } };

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
		bool big_endian;
		bool writable;
		const char *abi;
		const char *asm_needle1;
		const char *asm_needle2;
		const char *hdr_needle;
		const char *hdr_needle2;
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
			false,
			false,
			"stdcall",
			"movl %esp, %ebp",
			"movl %ebp, %esp",
			"__attribute__((stdcall))",
			"extern uint32_t bare_x86_fn(void) __asm__(\"_bare_x86_fn\") __attribute__((stdcall));",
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
			false,
			false,
			NULL,
			".arm\n",
			"push {r3, r4-r11, lr}",
			"#include <stdbool.h>\n",
			NULL,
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
			false,
			false,
			NULL,
			".thumb\n",
			".thumb_func\n",
			"extern void *thumb_ptr(const uint8_t *p);",
			NULL,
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
			false,
			false,
			"default",
			"stp x29, x30, [sp, #-96]!",
			"bl RZ_SYM(arm64_void)",
			"extern void arm64_void(void);",
			NULL,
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
			false,
			true,
			"win64",
			".section .rz_egg_rwx",
			".section __DATA,__rz_egg_rwx",
			"__attribute__((ms_abi))",
			NULL,
			"if (ps <= 0)",
		},
		{
			"s390x",
			"sysz",
			64,
			"uint64_t s390x_snippet(uint64_t a)",
			"s390x_snippet",
			s390x_code,
			sizeof(s390x_code),
			regs_s390,
			RZ_ARRAY_SIZE(regs_s390),
			NULL,
			true,
			false,
			NULL,
			"stmg %r6, %r15, 48(%r15)",
			"brasl %r14, RZ_SYM(s390x_snippet)",
			"extern uint64_t s390x_snippet(uint64_t a);",
			NULL,
			NULL,
		},
		{
			"hexagon",
			"hexagon",
			32,
			"uint32_t hex_entry(uint32_t v)",
			"hex_entry",
			hex_code,
			sizeof(hex_code),
			regs_hex,
			RZ_ARRAY_SIZE(regs_hex),
			NULL,
			false,
			false,
			NULL,
			"allocframe(#48)",
			"dealloc_return",
			"extern uint32_t hex_entry(uint32_t v);",
			NULL,
			NULL,
		},
		{
			"s390_alias",
			"s390",
			64,
			"uint64_t s390_alias(void)",
			"s390_alias",
			s390x_code,
			sizeof(s390x_code),
			NULL,
			0,
			NULL,
			true,
			false,
			"default",
			"big-endian",
			"lmg %r6, %r15, 208(%r15)",
			"extern uint64_t s390_alias(void);",
			NULL,
			NULL,
		},
		{
			"x64_sysv",
			"x86",
			64,
			"uint64_t sysv_fn(void)",
			"sysv_fn",
			x86_32_code,
			sizeof(x86_32_code),
			NULL,
			0,
			NULL,
			false,
			false,
			"sysv",
			".text\n",
			"subq $40, %rsp",
			"__attribute__((sysv_abi))",
			NULL,
			NULL,
		},
		{
			"x86_fastcall",
			"x86",
			32,
			"void *fast_fn(uint32_t a)",
			"fast_fn",
			x86_32_code,
			sizeof(x86_32_code),
			NULL,
			0,
			NULL,
			false,
			false,
			"fastcall",
			"movl 8(%ebp), %eax",
			"subl $12, %esp",
			"__attribute__((fastcall))",
			"extern void *fast_fn(uint32_t a) __asm__(\"_fast_fn\") __attribute__((fastcall));",
			NULL,
		},
		{
			"x86_cdecl",
			"x86",
			32,
			"uint32_t cdecl_fn(void)",
			"cdecl_fn",
			x86_32_code,
			sizeof(x86_32_code),
			NULL,
			0,
			NULL,
			false,
			false,
			"cdecl",
			".text\n",
			"movl -12(%ebp), %edi",
			"extern uint32_t cdecl_fn(void);",
			NULL,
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
			.big_endian = cases[i].big_endian,
			.signature = cases[i].sig,
			.chunks = &ch,
			.n_chunks = 1,
			.writable = cases[i].writable,
			.abi = cases[i].abi,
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
		if (cases[i].hdr_needle2) {
			mu_assert_true(strstr(hdr_txt, cases[i].hdr_needle2) != NULL, cases[i].hdr_needle2);
		}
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

	static const struct {
		int bits;
		const char *abi;
	} bad_abis[] = {
		{ 64, "bogus" },
		{ 64, "stdcall" },
		{ 64, "fastcall" },
		{ 64, "cdecl" },
		{ 32, "ms" },
		{ 32, "sysv" },
	};
	cfg.arch = "x86";
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad_abis); i++) {
		cfg.bits = bad_abis[i].bits;
		cfg.abi = bad_abis[i].abi;
		mu_assert_null(rz_egg_export_runnable(&cfg), "mismatched/unknown abi rejected");
	}
	cfg.abi = NULL;
	cfg.arch = "sysz";
	cfg.bits = 32;
	mu_assert_null(rz_egg_export_runnable(&cfg), "sysz rejects 32-bit");
	cfg.arch = "hexagon";
	cfg.bits = 64;
	mu_assert_null(rz_egg_export_runnable(&cfg), "hexagon rejects 64-bit");
	cfg.arch = "x86";
	cfg.bits = 64;

	cfg.has_entry = true;
	cfg.entry_addr = 0x2000;
	mu_assert_null(rz_egg_export_runnable(&cfg), "entry outside chunks rejected");
	cfg.has_entry = false;

	RzEggExportChunk overlap_ch[] = { { 0x1000, ret_op, 1 }, { 0x1000, ret_op, 1 } };
	cfg.chunks = overlap_ch;
	cfg.n_chunks = 2;
	cfg.preserve_offsets = true;
	mu_assert_null(rz_egg_export_runnable(&cfg), "overlapping chunks rejected");

	RzEggExportChunk huge_gap_ch[] = { { 0x1000, ret_op, 1 }, { 0x1000 + (20ULL * 1024 * 1024), ret_op, 1 } };
	cfg.chunks = huge_gap_ch;
	mu_assert_null(rz_egg_export_runnable(&cfg), "gap > 16 MiB rejected");

	RzEggExportChunk ovf_ch = { UT64_MAX, ret_op, 1 };
	cfg.chunks = &ovf_ch;
	cfg.n_chunks = 1;
	mu_assert_null(rz_egg_export_runnable(&cfg), "chunk address wrap rejected");
	cfg.preserve_offsets = false;
	cfg.chunks = &ch;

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

	// Win64 shadow-space safety + ms_abi direct C caller, preserve_offsets, entry_addr, and writable SMC
	static const ut8 win64_sum_code[] = {
		0x48, 0x89, 0x4c, 0x24, 0x08, 0x48, 0x89, 0x54, 0x24, 0x10,
		0x4c, 0x89, 0x44, 0x24, 0x18, 0x4c, 0x89, 0x4c, 0x24, 0x20,
		0x48, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x03, 0x44, 0x24, 0x10,
		0x48, 0x03, 0x44, 0x24, 0x18, 0x48, 0x03, 0x44, 0x24, 0x20, 0xc3
	};
	RzEggExportChunk w64_ch = { 0x60f0, win64_sum_code, sizeof(win64_sum_code) };
	RzEggExportReg w64_regs[] = { { "rcx", 10 }, { "rdx", 20 }, { "r8", 30 }, { "r9", 40 } };
	RzEggExportConfig w64_cfg = {
		.arch = "x86",
		.bits = 64,
		.signature = "uint64_t win64_sum(uint64_t a, uint64_t b, uint64_t c, uint64_t d)",
		.chunks = &w64_ch,
		.n_chunks = 1,
		.regs = w64_regs,
		.n_regs = 4,
		.out_dir = dir,
		.abi = "ms",
		.compile = true,
	};
	RzEggExportResult *w64_res = rz_egg_export_runnable(&w64_cfg);
	mu_assert_notnull(w64_res, "win64_sum export+compile");
	out = run_binary_capture(w64_res->binary_path, NULL, 0, &rc);
	mu_assert_eq(rc, 0, "win64_sum trampoline exit 0");
	mu_assert_streq(out, "0x64\n", "win64_sum shadow-space result");
	free(out);
	const char *w64_caller_src =
		"#include <inttypes.h>\n#include <stdio.h>\n#include \"win64_sum.h\"\n"
		"int main(void) { printf(\"0x%\" PRIx64 \"\\n\", win64_sum(1, 2, 3, 4)); return 0; }\n";
	mu_assert_true(compile_and_run_c_caller(dir, "w64_caller", w64_caller_src, w64_res->library_path, &out), "ms_abi caller");
	mu_assert_streq(out, "0xa\n", "ms_abi direct call result");
	free(out);
	rz_egg_export_result_free(w64_res);

	static const ut8 gap_entry[] = { 0xe8, 0x1b, 0x00, 0x00, 0x00, 0xc3 };
	static const ut8 gap_helper[] = { 0x48, 0x8d, 0x05, 0xd9, 0xef, 0xff, 0xff, 0x48, 0x8b, 0x00, 0xc3 };
	static const ut8 gap_data[] = { 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 };
	RzEggExportChunk gap_chunks[] = {
		{ 0x2000, gap_entry, sizeof(gap_entry) },
		{ 0x2020, gap_helper, sizeof(gap_helper) },
		{ 0x1000, gap_data, sizeof(gap_data) },
	};
	static const ut8 mid_blob[] = {
		0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
		0x48, 0x8d, 0x05, 0xf1, 0xff, 0xff, 0xff, 0x48, 0x8b, 0x00, 0xc3
	};
	RzEggExportChunk mid_ch = { 0x1000, mid_blob, sizeof(mid_blob) };
	static const ut8 smc_code[] = {
		0xfe, 0x05, 0x08, 0x00, 0x00, 0x00,
		0x0f, 0xb6, 0x05, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x41
	};
	RzEggExportChunk smc_ch = { 0x3000, smc_code, sizeof(smc_code) };

	struct {
		const char *sig;
		const RzEggExportChunk *chunks;
		size_t n_chunks;
		bool preserve_offsets;
		bool has_entry;
		ut64 entry_addr;
		bool writable;
		const char *expect;
	} adv_runs[] = {
		{ "uint64_t gap_rel_read(void)", gap_chunks, 3, true, false, 0, false, "0x1122334455667788\n" },
		{ "uint64_t mid_entry_read(void)", &mid_ch, 1, false, true, 0x1008, false, "0x1122334455667788\n" },
#if defined(__linux__)
		{ "uint64_t smc_inc(void)", &smc_ch, 1, false, false, 0, true, "0x42\n" },
#endif
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(adv_runs); i++) {
		RzEggExportConfig rcfg = {
			.arch = "x86",
			.bits = 64,
			.signature = adv_runs[i].sig,
			.chunks = adv_runs[i].chunks,
			.n_chunks = adv_runs[i].n_chunks,
			.preserve_offsets = adv_runs[i].preserve_offsets,
			.has_entry = adv_runs[i].has_entry,
			.entry_addr = adv_runs[i].entry_addr,
			.writable = adv_runs[i].writable,
			.out_dir = dir,
			.compile = true,
		};
		RzEggExportResult *rres = rz_egg_export_runnable(&rcfg);
		mu_assert_notnull(rres, adv_runs[i].sig);
		out = run_binary_capture(rres->binary_path, NULL, 0, &rc);
		mu_assert_eq(rc, 0, adv_runs[i].sig);
		mu_assert_streq(out, adv_runs[i].expect, adv_runs[i].sig);
		free(out);
		rz_egg_export_result_free(rres);
	}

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

			static const ut8 stdcall32_code[] = { 0x89, 0xf8, 0xc2, 0x08, 0x00 }; // mov eax, edi; ret 8
			RzEggExportChunk stdcall32_ch = { .addr = 0x4100, .bytes = stdcall32_code, .size = sizeof(stdcall32_code) };
			RzEggExportReg stdcall32_regs[] = { { "edi", 0x42 } };
			RzEggExportConfig stdcall32_cfg = {
				.arch = "x86",
				.bits = 32,
				.signature = "uint32_t x86_32_stdcall_ret8(uint32_t a, uint32_t b)",
				.chunks = &stdcall32_ch,
				.n_chunks = 1,
				.regs = stdcall32_regs,
				.n_regs = 1,
				.abi = "stdcall",
				.cflags = "-m32",
				.out_dir = dir,
				.compile = true,
			};
			RzEggExportResult *s32 = rz_egg_export_runnable(&stdcall32_cfg);
			mu_assert_notnull(s32, "native -m32 stdcall export+compile");
			out = run_binary_capture(s32->binary_path, NULL, 0, &rc);
			mu_assert_eq(rc, 0, "native -m32 stdcall exit 0");
			mu_assert_streq(out, "0x42\n", "x86_32 stdcall ret 8 stack recovery");
			free(out);
			rz_egg_export_result_free(s32);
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
