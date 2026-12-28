// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <errno.h>
#include <rz_flag.h>
#include "minunit.h"

struct {
	const char *base;
	const char *path;
	const char *expect;
} relpath_cases[] = {
	{ "that/loonks/heavy", "that/loonks/exponsive", "../exponsive" },
	{ "/that/loonks/heavy", "/that/loonks/exponsive", "../exponsive" },
	{ "do/you/////need/a/hand", "haha//no/thancs///", "../../../../../haha//no/thancs///" },
	{ "C:/attenshone/no/running/in", "C:/the/pool", "../../../../the/pool" },
	{ "/whomst/has/spillened/my", "/whomst/has/spillened/my/dryness", "dryness" },
};

#define RELPATH_CASES_COUNT (sizeof(relpath_cases) / sizeof(relpath_cases[0]))

bool test_rz_file_relpath(const char *base, const char *path, const char *expect) {
	char *base_local = rz_str_replace(strdup(base), "/", RZ_SYS_DIR, 1);
	char *path_local = rz_str_replace(strdup(path), "/", RZ_SYS_DIR, 1);
	char *expect_local = rz_str_replace(strdup(expect), "/", RZ_SYS_DIR, 1);
	char *rel = rz_file_relpath(base_local, path_local);
	mu_assert_streq(rel, expect_local, "relpath");
	free(base_local);
	free(path_local);
	free(expect_local);
	free(rel);
	mu_end;
}

bool test_rz_file_dirname(void) {
	char *s = rz_file_dirname(RZ_SYS_DIR "home" RZ_SYS_DIR "mememan" RZ_SYS_DIR "henlo.txt");
	mu_assert_notnull(s, "dirname not null");
	mu_assert_streq(s, RZ_SYS_DIR "home" RZ_SYS_DIR "mememan", "dirname");
	free(s);

	s = rz_file_dirname(RZ_SYS_DIR "home" RZ_SYS_DIR "mememan" RZ_SYS_DIR);
	mu_assert_notnull(s, "dirname not null");
	mu_assert_streq(s, RZ_SYS_DIR "home" RZ_SYS_DIR "mememan", "dirname");
	free(s);

	s = rz_file_dirname("orang");
	mu_assert_notnull(s, "dirname not null");
	mu_assert_streq(s, "", "dirname");
	free(s);

	s = rz_file_dirname(".");
	mu_assert_notnull(s, "dirname not null");
	mu_assert_streq(s, ".", "dirname");
	free(s);

	s = rz_file_dirname("..");
	mu_assert_notnull(s, "dirname not null");
	mu_assert_streq(s, "..", "dirname");
	free(s);

	mu_end;
}

bool test_rz_file_basename(void) {
	const char *s = rz_file_basename("./\\test/\\//\\abc//\\/123/\\o.txt");
	mu_assert_notnull(s, "basename not null");
#if __WINDOWS__
	mu_assert_streq(s, "o.txt", "basename is supposed to be o.txt");
#else
	mu_assert_streq(s, "\\o.txt", "basename is supposed to be \\o.txt");
#endif
	s = rz_file_basename("./\\test/\\//\\abc//\\/123\\/o.txt");
	mu_assert_notnull(s, "basename not null");
	mu_assert_streq(s, "o.txt", "basename is supposed to be o.txt");
	mu_end;
}

bool test_rz_file_dos_basename(void) {
	const char *s = rz_file_dos_basename("./\\test/\\//\\abc//\\/123/\\o.txt");
	mu_assert_notnull(s, "basename not null");
	mu_assert_streq(s, "o.txt", "basename is supposed to be o.txt");
	s = rz_file_basename("./\\test/\\//\\abc//\\/123\\/o.txt");
	mu_assert_notnull(s, "basename not null");
	mu_assert_streq(s, "o.txt", "basename is supposed to be o.txt");
	mu_end;
}

bool test_rz_file_mmap(void) {
	char *filename = rz_file_temp(NULL);
	RzMmap *m = rz_file_mmap(filename, O_RDWR | O_CREAT, 0644, 0xdead0000);
	mu_assert_notnull(m, "filename should be created");
	mu_assert_streq(m->filename, filename, "filename of mmaped area should ok");
	mu_assert_eq(m->len, 0, "mmaped file should be empty");
	mu_assert_eq(m->base, 0xdead0000, "base address is right");
	mu_assert_eq(m->perm, O_RDWR | O_CREAT, "mmaped perm should be ok");
	rz_file_mmap_resize(m, 0x10);
	// Sometimes rz_file_mmap_resize() can free file, we should ensure it doesn't do that
	mu_assert_notnull(m, "mmaped file should not be freed after resize");
	mu_assert_eq(m->len, 0x10, "mmaped file should be empty");
	mu_assert_eq(m->base, 0xdead0000, "base address is right");
	strcpy((char *)m->buf, "1234567890ABCDEF");
	rz_file_mmap_free(m);

	m = rz_file_mmap(filename, O_RDONLY, 0644, 0xdead0000);
	mu_assert_eq(m->len, 0x10, "mmaped file should be empty");
	mu_assert_eq(m->base, 0xdead0000, "base address is right");
	mu_assert_streq((char *)m->buf, "1234567890ABCDEF", "previous data has been written to file");
	rz_file_mmap_free(m);

#if __UNIX__
	m = rz_file_mmap(filename, O_RDWR, 0644, 0);
	mu_assert_notnull(m, "open for mmap-failure resize test");
	m->perm = O_WRONLY;
	mu_assert_false(rz_file_mmap_resize(m, 0x10), "resize fails cleanly when mmap fails");
	mu_assert_eq(m->fd, -1, "fd closed after mmap failure");
	mu_assert_null(m->buf, "buf cleared after mmap failure");
	mu_assert_eq(m->len, 0, "len cleared after mmap failure");
	rz_file_mmap_free(m);

#if defined(__linux__) || defined(__APPLE__)
	int pfd[2];
	mu_assert_eq(rz_sys_pipe(pfd, false), 0, "create pipe for non-seekable mmap test");
	char *fdpath = rz_str_newf("/dev/fd/%d", pfd[0]);
	mu_assert_notnull(fdpath, "pipe fdpath");
	errno = 0;
	mu_assert_null(rz_file_mmap(fdpath, O_RDONLY, 0, 0),
		"mmap non-seekable pipe fails cleanly");
	mu_assert_eq(errno, ESPIPE, "fails on lseek(ESPIPE), not mmap(ENOMEM)");
	free(fdpath);
	rz_sys_pipe_close(pfd[0]);
	rz_sys_pipe_close(pfd[1]);
#endif
#endif

	rz_file_rm(filename);
	free(filename);
	mu_end;
}

bool test_rz_file_rm_and_move(void) {
	mu_assert_false(rz_file_rm(""), "rm empty path returns false");

	char *src = rz_file_temp("rz_mv_src");
	char *dst = rz_file_temp("rz_mv_dst");
	mu_assert_notnull(src, "src temp path");
	mu_assert_notnull(dst, "dst temp path");
	mu_assert_true(rz_file_dump(src, (const ut8 *)"new", 3, false), "write src");
	mu_assert_true(rz_file_dump(dst, (const ut8 *)"old", 3, false), "write dst");

	mu_assert_true(rz_file_move(src, dst), "move overwrites existing dst");
	mu_assert_false(rz_file_exists(src), "src removed after move");
	size_t len = 0;
	char *content = rz_file_slurp(dst, &len);
	mu_assert_notnull(content, "slurp moved dst");
	mu_assert_eq(len, 3, "moved dst length");
	mu_assert_memeq((const ut8 *)content, (const ut8 *)"new", 3, "moved dst content");
	free(content);

	mu_assert_true(rz_file_rm(dst), "rm existing file returns true");
	mu_assert_false(rz_file_exists(dst), "dst removed");
	mu_assert_false(rz_file_rm(dst), "rm missing file returns false");

	char *dir = rz_file_temp("rz_rm_dir");
	mu_assert_notnull(dir, "dir temp path");
	mu_assert_true(rz_sys_mkdir(dir), "mkdir");
	mu_assert_true(rz_file_rm(dir), "rm existing directory returns true");
	mu_assert_false(rz_file_is_directory(dir), "dir removed");
	mu_assert_false(rz_file_rm(dir), "rm missing directory returns false");

	free(src);
	free(dst);
	free(dir);
	mu_end;
}

int all_tests() {
	size_t i;
	for (i = 0; i < RELPATH_CASES_COUNT; i++) {
		mu_run_test(test_rz_file_relpath, relpath_cases[i].base, relpath_cases[i].path, relpath_cases[i].expect);
	}
	mu_run_test(test_rz_file_dirname);
	mu_run_test(test_rz_file_basename);
	mu_run_test(test_rz_file_dos_basename);
	mu_run_test(test_rz_file_mmap);
	mu_run_test(test_rz_file_rm_and_move);
	return tests_passed != tests_run;
}

mu_main(all_tests)
