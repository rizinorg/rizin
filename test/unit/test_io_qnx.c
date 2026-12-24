// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: GPL-2.0-only

#include <rz_io.h>
#include <libqnxr.h>
#include "minunit.h"

bool test_qnxr_connect_long_host_and_cleanup(void) {
	libqnxr_t g = { 0 };
	mu_assert_eq(qnxr_init(&g), 0, "qnxr_init succeeds");
	mu_assert_notnull(g.send_buff, "send_buff allocated");
	mu_assert_notnull(g.read_buff, "read_buff allocated");

	// Hostname longer than g.host (256 bytes) must be truncated cleanly without buffer overflow
	// and failed connect must free g.sock and keep g.connected == 0.
	char long_host[400];
	memset(long_host, '!', sizeof(long_host) - 1);
	long_host[sizeof(long_host) - 1] = '\0';

	mu_assert_eq(qnxr_connect(&g, long_host, 0), -1, "connect to invalid long host fails cleanly");
	mu_assert_eq(strlen(g.host), sizeof(g.host) - 1, "g.host safely NUL-terminated at buffer bound");
	mu_assert_null(g.sock, "g.sock freed and NULLed on failed connect");
	mu_assert_eq(g.connected, 0, "g.connected remains 0 on failed connect");

	// qnxr_cleanup() must clear g.connected so a subsequent qnxr_disconnect() is safe.
	g.connected = 1;
	mu_assert_eq(qnxr_cleanup(&g), 0, "qnxr_cleanup succeeds");
	mu_assert_eq(g.connected, 0, "qnxr_cleanup resets connected flag");
	mu_assert_null(g.sock, "qnxr_cleanup NULLs sock");
	mu_assert_null(g.send_buff, "qnxr_cleanup NULLs send_buff");
	mu_assert_null(g.read_buff, "qnxr_cleanup NULLs read_buff");
	mu_assert_eq(qnxr_disconnect(&g), 0, "qnxr_disconnect after cleanup is a safe no-op");
	mu_end;
}

bool test_io_qnx_open_failed_connect_no_leak(void) {
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	mu_assert_null(rz_io_open_nomap(io, "qnx://invalid_host_!@#:0", RZ_PERM_R, 0),
		"qnx:// failed connect returns NULL cleanly without leaking");
	rz_io_free(io);
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_qnxr_connect_long_host_and_cleanup);
	mu_run_test(test_io_qnx_open_failed_connect_no_leak);
	return tests_passed != tests_run;
}

mu_main(all_tests)
