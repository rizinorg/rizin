// SPDX-FileCopyrightText: 2026 Siddharth Mishra <admin@brightprogrammer.in>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "minunit.h"

/**
 * The c166 raw loader walks the vector table in steps of 4 bytes.
 * When every slot is a jmp (0xFA), the walk must stop at the end of
 * the buffer and must not read buf[size] (or buf[size + 4]).
 * The buffer is allocated with its exact size, so ASan reports any read
 * past the end.
 */
static bool test_c166_vector_table_end(void) {
	ut8 data[64];
	for (size_t i = 0; i < sizeof(data); i += 4) {
		data[i + 0] = 0xFA;
		data[i + 1] = 0x00;
		data[i + 2] = 0x00;
		data[i + 3] = 0x00;
	}
	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	mu_assert_notnull(buf, "buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "c166";
	opt.filename = "c166_vector_table_end";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "c166 file loaded");
	mu_assert_notnull(bf->o, "c166 object loaded");
	mu_assert_streq(bf->o->plugin->name, "c166", "c166 plugin");
	const RzPVector *symbols = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(symbols, "symbols");
	// One ISR per 4-byte slot inside the buffer, none past its end.
	mu_assert_eq(rz_pvector_len(symbols), sizeof(data) / 4, "isr count");
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static bool test_c166_short_slot_at_end(void) {
	// The second slot is not a jmp: the loader must not peek at buf[8].
	const ut8 data[] = { 0xFA, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00 };
	RzBuffer *buf = rz_buf_new_with_bytes(data, sizeof(data));
	mu_assert_notnull(buf, "buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "c166";
	opt.filename = "c166_short_slot_at_end";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "c166 file loaded");
	mu_assert_notnull(bf->o, "c166 object loaded");
	const RzPVector *symbols = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(symbols, "symbols");
	mu_assert_eq(rz_pvector_len(symbols), 1, "isr count");
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static bool test_c166_empty_buffer(void) {
	RzBuffer *buf = rz_buf_new_with_bytes((const ut8 *)"", 0);
	mu_assert_notnull(buf, "buffer");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "c166";
	opt.filename = "c166_empty";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_null(bf, "empty c166 buffer rejected without OOB read");
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_c166_vector_table_end);
	mu_run_test(test_c166_short_slot_at_end);
	mu_run_test(test_c166_empty_buffer);
	return tests_passed != tests_run;
}

mu_main(all_tests)
