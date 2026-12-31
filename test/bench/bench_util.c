// SPDX-FileCopyrightText: 2026 Anton Angelov <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "bench_utils.h"
#include <rz_util.h>

/**
 * \file bench_util.c
 * \brief Benchmarks for `rz_util` functions
 */

static void bench_rz_bits_trailing_zeros(RzTable *t_out) {
	ut64 v = 0;

	RZ_BENCH_RUN("bench_rz_bits_trailing_zeros", t_out, 5000000, {
		RZ_DONT_OPTIMIZE(size_t, rz_bits_trailing_zeros(v++));
	});
}

#define HEX_BYTES_N 1024

static ut8 *hex_gen_bytes(void) {
	ut8 *in = malloc(HEX_BYTES_N);
	for (int i = 0; i < HEX_BYTES_N; i++) {
		in[i] = (ut8)(i * 37);
	}
	return in;
}

static char *hex_gen_str(size_t nchars) {
	char *hex = malloc(nchars + 1);
	static const char digits[] = "0123456789abcdef";
	for (size_t i = 0; i < nchars; i++) {
		hex[i] = digits[(i * 13) & 0xf];
	}
	hex[nchars] = '\0';
	return hex;
}

static void bench_rz_hex_bin2str(RzTable *t_out) {
	ut8 *in = hex_gen_bytes();
	char *out = malloc(HEX_BYTES_N * 2 + 1);
	RZ_BENCH_RUN("rz_hex_bin2str 1KB", t_out, 3000, {
		RZ_DONT_OPTIMIZE(int, rz_hex_bin2str(in, HEX_BYTES_N, out));
	});
	free(in);
	free(out);
}

static void bench_rz_hex_bin2strdup(RzTable *t_out) {
	ut8 *in = hex_gen_bytes();
	RZ_BENCH_RUN("rz_hex_bin2strdup 1KB", t_out, 3000, {
		char *s = rz_hex_bin2strdup(in, HEX_BYTES_N);
		free(s);
	});
	free(in);
}

static void bench_rz_hex_str2bin(RzTable *t_out) {
	char *hex = hex_gen_str(HEX_BYTES_N * 2);
	ut8 *out = malloc(HEX_BYTES_N + 16);
	RZ_BENCH_RUN("rz_hex_str2bin 2048 chars", t_out, 3000, {
		RZ_DONT_OPTIMIZE(int, rz_hex_str2bin(hex, out));
	});
	free(hex);
	free(out);
}

static void bench_rz_hex_str2bin_msb(RzTable *t_out) {
	char *hex2k = hex_gen_str(HEX_BYTES_N * 2);
	ut8 *out = malloc(HEX_BYTES_N * 4 + 16);
	RZ_BENCH_RUN("rz_hex_str2bin_msb 2048 chars", t_out, 1000, {
		RZ_DONT_OPTIMIZE(int, rz_hex_str2bin_msb(hex2k, out));
	});
	free(hex2k);

	char *hex8k = hex_gen_str(HEX_BYTES_N * 8);
	RZ_BENCH_RUN("rz_hex_str2bin_msb 8192 chars", t_out, 200, {
		RZ_DONT_OPTIMIZE(int, rz_hex_str2bin_msb(hex8k, out));
	});
	free(hex8k);
	free(out);
}

/** \brief Scan the same section names packed together or separated by NUL padding. */
static bool bench_rz_scan_strings_raw(RZ_NONNULL RzTable *t_out, bool padded) {
	static const ut8 names[] = ".text\0.data\0.rodata\0.debug_info";
	const size_t group_size = padded ? 128 : sizeof(names);
	const size_t size = 64 * 1024;
	const RzUtilStrScanOptions opt = {
		.max_str_length = 256,
		.min_str_length = 4,
		.check_ascii_freq = true,
	};
	ut8 *buf = calloc(size, 1);
	RzList /*<RzDetectedString *>*/ *found = rz_list_newf((RzListFree)rz_detected_string_free);
	if (!buf || !found) {
		free(buf);
		rz_list_free(found);
		return false;
	}
	size_t groups = size / group_size;
	for (size_t i = 0; i < groups; i++) {
		memcpy(buf + i * group_size, names, sizeof(names));
	}
	const char *label = padded ? "rz_scan_strings_raw 64 KiB padded" : "rz_scan_strings_raw 64 KiB dense";
	const int expected = 4 * groups;
	bool ok = true;
	RZ_BENCH_RUN(label, t_out, 20, {
		ok &= rz_scan_strings_raw(buf, found, &opt, 0, size, RZ_STRING_ENC_GUESS) == expected;
		rz_list_purge(found);
	});
	rz_list_free(found);
	free(buf);
	return ok;
}

int main() {
	RzTable *t = rz_table_new();
	RZ_BENCH_TABLE_INIT(t);

	// Micro benchmarks
	bench_rz_bits_trailing_zeros(t);

	bench_rz_hex_bin2str(t);
	bench_rz_hex_bin2strdup(t);
	bench_rz_hex_str2bin(t);
	bench_rz_hex_str2bin_msb(t);
	if (!bench_rz_scan_strings_raw(t, true) || !bench_rz_scan_strings_raw(t, false)) {
		eprintf("String scan benchmark setup or result validation failed.\n");
		rz_table_free(t);
		return 1;
	}

	// Print results
	RZ_BENCH_TABLE_PRINT_AND_FREE(t);
	return 0;
}
