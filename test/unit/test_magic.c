// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_magic.h>
#include <rz_util.h>
#include "minunit.h"

static bool load_and_match(const char *magic_src, const char *expect) {
	char *path = NULL;
	int fd = rz_file_mkstemp("magic", &path);
	if (fd < 0) {
		return false;
	}
	close(fd);
	bool ok = rz_file_dump(path, (const ut8 *)magic_src, strlen(magic_src), false);
	RzMagic *m = rz_magic_new();
	ok = ok && m && rz_magic_load(m, path);
	const ut8 buf[] = "hello world";
	char *res = ok ? rz_magic_buffer(m, buf, sizeof(buf) - 1) : NULL;
	ok = res && strstr(res, expect);
	free(res);
	rz_magic_free(m);
	rz_file_rm(path);
	free(path);
	return ok;
}

static bool test_magic_load_no_trailing_newline(void) {
	// Last line without '\n' must not make the loader scan past the line buffer.
	mu_assert_true(load_and_match("0\tstring\thello\tHELLO-NONL", "HELLO-NONL"), "magic without trailing newline");
	mu_end;
}

static bool test_magic_load_long_line(void) {
	// Lines longer than the fgets() buffer are split without a '\n' in the first chunk.
	RzStrBuf *sb = rz_strbuf_new("0\tstring\thello\tLONG");
	for (int i = 0; i < 5000; i++) {
		rz_strbuf_append(sb, "A");
	}
	rz_strbuf_append(sb, "\n0\tstring\thello\tHELLO-AFTER\n");
	char *src = rz_strbuf_drain(sb);
	// Only checks that loading does not read/write out of bounds (run with ASan).
	(void)load_and_match(src, "HELLO");
	free(src);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_magic_load_no_trailing_newline);
	mu_run_test(test_magic_load_long_line);
	return tests_passed != tests_run;
}

mu_main(all_tests)
