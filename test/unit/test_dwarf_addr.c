// SPDX-FileCopyrightText: 2026 Suyog Verma <suyogverma0057@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_bin_dwarf.h>
#include "../../librz/bin/dwarf/macro.h"
#include "../../librz/bin/dwarf/endian_reader.h"
#include "minunit.h"

bool test_dwarf_addr_get(void) {
	ut8 d[24] = { 0 };
	rz_write_le32(d, 20); // unit_length
	rz_write_le16(d + 4, 5); // DWARF version
	d[6] = 8; // address_size
	d[7] = 0; // segment_selector_size
	rz_write_le64(d + 8, 0x1111111111111111ULL); // entry 0
	rz_write_le64(d + 16, 0x2222222222222222ULL); // entry 1

	RzBinDwarfAddr *a = rz_bin_dwarf_addr_new(
		RzBinEndianReader_new(d, sizeof(d), false, false, NULL));
	mu_assert_notnull(a, "addr");
	ut64 v = 0;

	mu_assert_true(rz_bin_dwarf_addr_get(a, &v, 8, 8, 0), "index 0");
	mu_assert_eq(v, 0x1111111111111111ULL, "entry 0");
	mu_assert_true(rz_bin_dwarf_addr_get(a, &v, 8, 8, 1), "index 1");
	mu_assert_eq(v, 0x2222222222222222ULL, "entry 1");

	mu_assert_false(rz_bin_dwarf_addr_get(a, &v, 8, 8, 2), "just past end");
	mu_assert_false(rz_bin_dwarf_addr_get(a, &v, 8, 8, 0x1000000000000000ULL), "wraps to entry 1");
	mu_assert_false(rz_bin_dwarf_addr_get(a, &v, 8, 8, 0x1fffffffffffffffULL), "wraps to header");
	mu_assert_false(rz_bin_dwarf_addr_get(a, &v, 8, 8, 0x2000000000000000ULL), "wraps to entry 0");
	mu_assert_false(rz_bin_dwarf_addr_get(a, &v, 0, 8, 0), "zero address size");
	mu_assert_false(rz_bin_dwarf_addr_get(a, &v, 8, 25, 0), "base past end");
	rz_bin_dwarf_addr_free(a);
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_dwarf_addr_get);
	return tests_passed != tests_run;
}

mu_main(all_tests)