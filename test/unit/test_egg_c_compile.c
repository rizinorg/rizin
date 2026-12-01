// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_egg.h>
#include <rz_bin.h>
#if HAVE_SIGACTION
#include <signal.h>
#endif
#include "minunit.h"

#if defined(__linux__) && defined(__x86_64__)
#include <fcntl.h>
#include <sys/stat.h>
#endif

static bool test_egg_c_compile_unsupported_triplet(void) {
	RzPath *sys_path = rz_path_new();
	mu_assert_notnull(sys_path, "rz_path_new");
	char *out = rz_egg_compile_c_source("dummy.c", "x86", "plan9", 64, sys_path);
	mu_assert_null(out, "unsupported triplet returns NULL");
	rz_path_free(sys_path);
	mu_end;
}

static bool test_egg_c_compile_bad_compiler_and_syntax_error(void) {
	RzPath *sys_path = rz_path_new();
	mu_assert_notnull(sys_path, "rz_path_new");

	char *orig_cc = rz_sys_getenv("CC");
#if HAVE_SIGACTION
	struct sigaction sa_before;
	mu_assert_eq(sigaction(SIGCHLD, NULL, &sa_before), 0, "query SIGCHLD before");
#endif
	rz_sys_setenv("CC", "rz_nonexistent_compiler_xyz -O1");
	char *out = rz_egg_compile_c_source("dummy.c", "x86", "linux", 64, sys_path);
	mu_assert_null(out, "nonexistent compiler fails cleanly");
#if HAVE_SIGACTION
	struct sigaction sa_after;
	mu_assert_eq(sigaction(SIGCHLD, NULL, &sa_after), 0, "query SIGCHLD after");
	mu_assert_true(sa_after.sa_handler == sa_before.sa_handler, "SIGCHLD handler preserved");
#endif

	// Whitespace-only CC fails argv parsing cleanly
	rz_sys_setenv("CC", "   ");
	out = rz_egg_compile_c_source("dummy.c", "x86", "linux", 64, sys_path);
	mu_assert_null(out, "whitespace-only CC fails cleanly");

	// Empty CC falls back to PATH lookup (exercises empty-env free)
	rz_sys_setenv("CC", "");
	char *tmp_base = NULL;
	int fd = rz_file_mkstemp("rz_egg_bad", &tmp_base);
	mu_assert_neq(fd, -1, "mkstemp bad source");
	close(fd);
	char *tmp_src = rz_str_newf("%s.c", tmp_base);
	mu_assert_notnull(tmp_src, "tmp_src");
	const char *bad_c = "int main(void) { syntax error here }\n";
	mu_assert_true(rz_file_dump(tmp_src, (const ut8 *)bad_c, strlen(bad_c), false), "dump bad source");

	char *bad_out = rz_egg_compile_c_source(tmp_src, "x86", "linux", 64, sys_path);
	mu_assert_null(bad_out, "compiler error fails cleanly");
	rz_file_rm(tmp_src);
	rz_file_rm(tmp_base);
	free(tmp_src);
	free(tmp_base);

	rz_sys_setenv("CC", orig_cc);
	free(orig_cc);
	rz_path_free(sys_path);
	mu_end;
}

#if defined(__linux__) && defined(__x86_64__)
static bool test_egg_c_compile_spaces_and_readonly_dir(void) {
	char *tmpdir = rz_file_tmpdir();
	mu_assert_notnull(tmpdir, "tmpdir");

	char *ro_dir = rz_str_newf("%s/rz egg ro dir %d", tmpdir, rz_sys_getpid());
	free(tmpdir);
	mu_assert_notnull(ro_dir, "ro_dir");
	mu_assert_true(rz_sys_mkdirp(ro_dir), "mkdir dir with spaces");

	char *src_path = rz_str_newf("%s/hello world.c", ro_dir);
	char *sflib_path = rz_str_newf("%s/test sflib.h", ro_dir);
	mu_assert_notnull(src_path, "src_path");
	mu_assert_notnull(sflib_path, "sflib_path");

	const char *hdr =
		"static inline long sys_write(int fd, const void *buf, unsigned long len) {\n"
		"  long ret;\n"
		"  __asm__ volatile (\"syscall\" : \"=a\"(ret) : \"a\"(1), \"D\"(fd), \"S\"(buf), \"d\"(len) : \"rcx\", \"r11\", \"memory\");\n"
		"  return ret;\n"
		"}\n"
		"static inline void sys_exit(int code) {\n"
		"  __asm__ volatile (\"syscall\" : : \"a\"(60), \"D\"(code) : \"rcx\", \"r11\", \"memory\");\n"
		"}\n";
	const char *src =
		"int main(void) {\n"
		"  sys_write(1, \"OK_SUBPROC\\n\", 11);\n"
		"  sys_exit(0);\n"
		"  return 0;\n"
		"}\n";
	mu_assert_true(rz_file_dump(sflib_path, (const ut8 *)hdr, strlen(hdr), false), "dump header");
	mu_assert_true(rz_file_dump(src_path, (const ut8 *)src, strlen(src), false), "dump source");

	// Lock source directory read-only via dir fd to avoid path-based chmod TOCTOU
	int ro_dir_fd = open(ro_dir, O_RDONLY | O_DIRECTORY);
	mu_assert_neq(ro_dir_fd, -1, "open ro_dir");
	mu_assert_eq(fchmod(ro_dir_fd, 0555), 0, "fchmod read-only");

	char *orig_sflib = rz_sys_getenv("SFLIBPATH");
	char *orig_cflags = rz_sys_getenv("CFLAGS");
	char *orig_ldflags = rz_sys_getenv("LDFLAGS");
	rz_sys_setenv("SFLIBPATH", sflib_path);
	rz_sys_setenv("CFLAGS", "-O1");
	rz_sys_setenv("LDFLAGS", "-O1");

	RzPath *sys_path = rz_path_new();
	mu_assert_notnull(sys_path, "rz_path_new");
	char *text_path = rz_egg_compile_c_source(src_path, "x86", "linux", 64, sys_path);
	rz_path_free(sys_path);

	rz_sys_setenv("SFLIBPATH", orig_sflib);
	rz_sys_setenv("CFLAGS", orig_cflags);
	rz_sys_setenv("LDFLAGS", orig_ldflags);
	free(orig_sflib);
	free(orig_cflags);
	free(orig_ldflags);

	// Restore writable permission before assertions so cleanup always succeeds
	fchmod(ro_dir_fd, 0755);
	close(ro_dir_fd);

	mu_assert_notnull(text_path, "compiled from read-only dir with spaces in path");

	size_t text_sz = 0;
	char *text_bytes = rz_file_slurp(text_path, &text_sz);
	rz_file_rm(text_path);
	free(text_path);
	mu_assert_notnull(text_bytes, "slurp text bytes");
	mu_assert_true(text_sz > 0, "non-empty .text output");

	// Wrap .text in ELF64 and execute to verify functional shellcode
	RzBin *rbin = rz_bin_new();
	mu_assert_notnull(rbin, "rz_bin_new");
	RzBinArchOptions opts;
	rz_bin_arch_options_init(&opts, "x86", 64);
	RzBuffer *elf = rz_bin_create(rbin, "elf64", (const ut8 *)text_bytes, (int)text_sz, NULL, 0, &opts);
	free(text_bytes);
	rz_bin_free(rbin);
	mu_assert_notnull(elf, "rz_bin_create elf64");

	char *elf_path = NULL;
	int efd = rz_file_mkstemp("rz_egg_elf", &elf_path);
	mu_assert_neq(efd, -1, "mkstemp elf");
	ut64 elf_sz = 0;
	const ut8 *elf_data = rz_buf_get_whole_hot_paths(elf, &elf_sz);
	mu_assert_eq(write(efd, elf_data, elf_sz), (ssize_t)elf_sz, "write elf");
	mu_assert_eq(fchmod(efd, 0755), 0, "fchmod elf executable");
	close(efd);
	rz_buf_free(elf);

	mu_assert_true(rz_subprocess_init(), "subprocess init");
	RzSubprocess *proc = rz_subprocess_start(elf_path, NULL, 0, NULL, NULL, 0);
	mu_assert_notnull(proc, "subprocess start");
	mu_assert_eq(rz_subprocess_wait(proc, 5000), RZ_SUBPROCESS_DEAD, "elf exited");
	RzSubprocessOutput *out = rz_subprocess_drain(proc);
	rz_subprocess_free(proc);
	rz_subprocess_fini();

	rz_file_rm(elf_path);
	free(elf_path);
	rz_file_rm(src_path);
	rz_file_rm(sflib_path);
	rz_file_rm(ro_dir);
	free(src_path);
	free(sflib_path);
	free(ro_dir);

	mu_assert_notnull(out, "subprocess output");
	mu_assert_eq(out->ret, 0, "elf exit 0");
	mu_assert_eq(out->out_len, 11, "stdout len");
	mu_assert_memeq(out->out, (const ut8 *)"OK_SUBPROC\n", 11, "stdout matches");
	rz_subprocess_output_free(out);

	// Non-ELF linked output triggers objcopy fallback path (egg_link_object_via_objdump)
	char *empty_base = NULL;
	int empty_fd = rz_file_mkstemp("rz_egg_empty", &empty_base);
	mu_assert_neq(empty_fd, -1, "mkstemp empty source");
	close(empty_fd);
	char *empty_src = rz_str_newf("%s.c", empty_base);
	char *empty_hdr = rz_str_newf("%s.h", empty_base);
	mu_assert_true(rz_file_dump(empty_hdr, (const ut8 *)"/* empty */\n", 12, false), "dump empty hdr");
	mu_assert_true(rz_file_dump(empty_src, (const ut8 *)"int main(void) { return 0; }\n", 29, false), "dump empty src");

	char *orig_sflib2 = rz_sys_getenv("SFLIBPATH");
	char *orig_ldflags2 = rz_sys_getenv("LDFLAGS");
	rz_sys_setenv("SFLIBPATH", empty_hdr);
	rz_sys_setenv("LDFLAGS", "-Wl,--oformat=binary");
	RzPath *sys_path2 = rz_path_new();
	char *fallback_out = rz_egg_compile_c_source(empty_src, "x86", "linux", 64, sys_path2);
	rz_path_free(sys_path2);
	rz_sys_setenv("SFLIBPATH", orig_sflib2);
	rz_sys_setenv("LDFLAGS", orig_ldflags2);
	free(orig_sflib2);
	free(orig_ldflags2);
	mu_assert_null(fallback_out, "non-ELF linked output fails cleanly after objcopy fallback");
	rz_file_rm(empty_src);
	rz_file_rm(empty_hdr);
	rz_file_rm(empty_base);
	free(empty_src);
	free(empty_hdr);
	free(empty_base);
	mu_end;
}
#endif

static int all_tests(void) {
	mu_run_test(test_egg_c_compile_unsupported_triplet);
	mu_run_test(test_egg_c_compile_bad_compiler_and_syntax_error);
#if defined(__linux__) && defined(__x86_64__)
	mu_run_test(test_egg_c_compile_spaces_and_readonly_dir);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
