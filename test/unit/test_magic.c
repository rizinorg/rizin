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

static char *load_and_match_buf(const char *magic_src, const ut8 *buf, size_t buf_len) {
	char *path = NULL;
	int fd = rz_file_mkstemp("magic", &path);
	if (fd < 0) {
		return NULL;
	}
	close(fd);
	bool ok = rz_file_dump(path, (const ut8 *)magic_src, strlen(magic_src), false);
	RzMagic *m = rz_magic_new();
	ok = ok && m && rz_magic_load(m, path);
	ut8 *exact = malloc(buf_len);
	if (!exact) {
		ok = false;
	} else {
		memcpy(exact, buf, buf_len);
	}
	char *res = ok ? rz_magic_buffer(m, exact, buf_len) : NULL;
	free(exact);
	rz_magic_free(m);
	rz_file_rm(path);
	free(path);
	return res;
}

static bool test_magic_search_bounds_and_not(void) {
	// Match near the end of an exact-sized heap buffer (no NUL terminator):
	// magic_add_string must bound by remaining bytes from `found`, not `ms->offset`.
	const ut8 near_end[12] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', 'X', 'Y', 'Z' };
	char *res = load_and_match_buf("0\tsearch/16\tXY\tFOUND %s\n", near_end, sizeof(near_end));
	mu_assert_notnull(res, "search near end matched");
	mu_assert_strcontains(res, "FOUND XYZ", "search near end result");
	free(res);

	// Negated search non-match (`test_not == 1`, `found == NULL`): must not NULL-deref.
	const ut8 no_match[] = "hello world";
	res = load_and_match_buf("0\tsearch/16\t!ZZZ\tNOTFOUND %s\n", no_match, sizeof(no_match) - 1);
	free(res);
	mu_end;
}

static bool test_magic_qdate_out_of_range(void) {
	// Out-of-range 64-bit timestamps (0x7fffffffffffffff) cause gmtime_r/localtime_r to fail;
	// must not pass NULL to rz_asctime_r or read uninitialized stack bytes.
	const ut8 max_le[8] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f };
	const ut8 max_be[8] = { 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	const char *rules_le[] = {
		"0\tleqldate\tx\tLEQLDATE %s\n",
		"0\tleqdate\tx\tLEQDATE %s\n",
		"0\tuleqldate\tx\tULEQLDATE %s\n",
		"0\tuleqdate\tx\tULEQDATE %s\n",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rules_le); i++) {
		char *res = load_and_match_buf(rules_le[i], max_le, sizeof(max_le));
		mu_assert_null(res, "out-of-range LE qdate must fail cleanly");
		free(res);
	}
	const char *rules_be[] = {
		"0\tbeqldate\tx\tBEQLDATE %s\n",
		"0\tbeqdate\tx\tBEQDATE %s\n",
		"0\tubeqldate\tx\tUBEQLDATE %s\n",
		"0\tubeqdate\tx\tUBEQDATE %s\n",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rules_be); i++) {
		char *res = load_and_match_buf(rules_be[i], max_be, sizeof(max_be));
		mu_assert_null(res, "out-of-range BE qdate must fail cleanly");
		free(res);
	}

	// Unsigned 64-bit UINT64_MAX wraps negative if blindly cast to signed time_t; must fail cleanly.
	const ut8 umax[8] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	char *res = load_and_match_buf("0\tuleqdate\tx\tULEQDATE %s\n", umax, sizeof(umax));
	mu_assert_null(res, "UINT64_MAX uleqdate must fail cleanly");
	free(res);

	// Valid epoch 0 timestamps across date/udate/qdate/uqdate still format cleanly.
	const ut8 zero_ts[8] = { 0 };
	const char *valid_rules[] = {
		"0\tledate\tx\tDATE %s\n",
		"0\tuledate\tx\tDATE %s\n",
		"0\tleqdate\tx\tDATE %s\n",
		"0\tuleqdate\tx\tDATE %s\n",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(valid_rules); i++) {
		res = load_and_match_buf(valid_rules[i], zero_ts, sizeof(zero_ts));
		mu_assert_notnull(res, "valid date matched");
		mu_assert_strcontains(res, "1970", "valid date formatted");
		free(res);
	}
	mu_end;
}

static bool test_magic_udate_endian_and_local(void) {
	// Timestamp 0x00015181 (86401 = 1970-01-02 00:00:01 UTC):
	// big-endian bytes differ from little-endian (0x81510100), so ubedate/ubeldate
	// must byte-swap on LE hosts and uledate/uleldate on BE hosts.
	// Set a non-UTC timezone so local-time formatting differs from UTC even on UTC CI runners.
	char *orig_tz = rz_sys_getenv("TZ");
	rz_sys_setenv("TZ", "UTC-5");
#if __WINDOWS__
	_tzset();
#else
	tzset();
#endif

	const ut8 be_ts[4] = { 0x00, 0x01, 0x51, 0x81 };
	const ut8 le_ts[4] = { 0x81, 0x51, 0x01, 0x00 };
	const uint32_t host_ts = 0x00015181;
	time_t t = 0x00015181;
	char expect_local[64] = { 0 };
	mu_assert_notnull(rz_ctime_r(&t, expect_local), "rz_ctime_r");
	expect_local[strcspn(expect_local, "\n")] = '\0';
	mu_assert_null(strstr(expect_local, "00:00:01"), "local time differs from UTC");

	char *res = load_and_match_buf("0\tubedate\t=86401\tUBEDATE %s\n", be_ts, sizeof(be_ts));
	mu_assert_notnull(res, "ubedate matches big-endian timestamp 86401");
	mu_assert_strcontains(res, "Jan  2 00:00:01 1970", "ubedate formats UTC timestamp 86401");
	free(res);

	res = load_and_match_buf("0\tuledate\t=86401\tULEDATE %s\n", le_ts, sizeof(le_ts));
	mu_assert_notnull(res, "uledate matches little-endian timestamp 86401");
	mu_assert_strcontains(res, "Jan  2 00:00:01 1970", "uledate formats UTC timestamp 86401");
	free(res);

	res = load_and_match_buf("0\tubeldate\t=86401\tUBELDATE %s\n", be_ts, sizeof(be_ts));
	mu_assert_notnull(res, "ubeldate matches big-endian timestamp 86401");
	mu_assert_strcontains(res, expect_local, "ubeldate formats local timestamp 86401");
	free(res);

	res = load_and_match_buf("0\tuleldate\t=86401\tULELDATE %s\n", le_ts, sizeof(le_ts));
	mu_assert_notnull(res, "uleldate matches little-endian timestamp 86401");
	mu_assert_strcontains(res, expect_local, "uleldate formats local timestamp 86401");
	free(res);

	res = load_and_match_buf("0\tuldate\t=86401\tULDATE %s\n", (const ut8 *)&host_ts, sizeof(host_ts));
	mu_assert_notnull(res, "uldate matches host-endian timestamp 86401");
	mu_assert_strcontains(res, expect_local, "uldate formats local timestamp 86401");
	free(res);

	rz_sys_setenv("TZ", orig_tz);
	free(orig_tz);
#if __WINDOWS__
	_tzset();
#else
	tzset();
#endif
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_magic_load_no_trailing_newline);
	mu_run_test(test_magic_load_long_line);
	mu_run_test(test_magic_search_bounds_and_not);
	mu_run_test(test_magic_qdate_out_of_range);
	mu_run_test(test_magic_udate_endian_and_local);
	return tests_passed != tests_run;
}

mu_main(all_tests)
