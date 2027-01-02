// SPDX-FileCopyrightText: 2019 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_io.h>
#include <stdlib.h>
#include "minunit.h"

bool test_uleb128_small(void) {
	int len;
	ut8 *data = rz_uleb128_encode(0xbeef, &len);
	mu_assert_eq(len, 3, "uleb128 encoded should be 3 bytes");
	mu_assert_memeq(data, (ut8 *)"\xef\xfd\x02", 3, "right bytes");

	ut64 val;
	rz_uleb128(data, len, &val, NULL);
	mu_assert_eq(val, 0xbeef, "uleb128 decoded");

	rz_uleb128_decode(data, &len, &val);
	mu_assert_eq(val, 0xbeef, "uleb128 decoded");
	free(data);

	RzBuffer *b = rz_buf_new_with_bytes((ut8 *)"\xef\xfd\x02", 3);
	int r = rz_buf_uleb128(b, &val);
	mu_assert_eq(r, 3, "buf_uleb128 decode worked");
	mu_assert_eq(val, 0xbeef, "buf_uleb128 right val");
	rz_buf_free(b);
	mu_end;
}

bool test_sleb128_small(void) {
	st64 val;
	const ut8 *data = (const ut8 *)"\xd3\xc2\x7c";
	val = rz_sleb128(&data, data + 3);
	mu_assert_eq(val, -0xdead, "sleb128 decoded");

	RzBuffer *b = rz_buf_new_with_bytes((ut8 *)"\xd3\xc2\x7c", 3);
	int r = rz_buf_sleb128(b, &val);
	mu_assert_eq(r, 3, "buf_sleb128 decode worked");
	mu_assert_eq(val, -0xdead, "buf_sleb128 right val");
	rz_buf_free(b);

	mu_end;
}

bool test_uleb128_big(void) {
	int len;
	ut8 *data = rz_uleb128_encode(9019283812387, &len);
	mu_assert_eq(len, 7, "uleb128 encoded should be 7 bytes");
	mu_assert_memeq(data, (ut8 *)"\xa3\xe0\xd4\xb9\xbf\x86\x02", 7, "right bytes");

	ut64 val;
	rz_uleb128(data, len, &val, NULL);
	mu_assert_eq(val, 9019283812387, "uleb128 decoded");

	rz_uleb128_decode(data, &len, &val);
	mu_assert_eq(val, 9019283812387, "uleb128 decoded");
	free(data);

	RzBuffer *b = rz_buf_new_with_bytes((ut8 *)"\xa3\xe0\xd4\xb9\xbf\x86\x02", 7);
	int r = rz_buf_uleb128(b, &val);
	mu_assert_eq(r, 7, "buf_uleb128 decode worked");
	mu_assert_eq(val, 9019283812387, "buf_uleb128 right val");
	rz_buf_free(b);
	mu_end;
}

bool test_sleb128_big(void) {
	st64 val;
	const ut8 *data = (ut8 *)"\xdd\x9f\xab\xc6\xc0\xf9\x7d";
	val = rz_sleb128(&data, data + 7);
	mu_assert_eq(val, -9019283812387, "sleb128 decoded");

	RzBuffer *b = rz_buf_new_with_bytes((ut8 *)"\xdd\x9f\xab\xc6\xc0\xf9\x7d", 7);
	int r = rz_buf_sleb128(b, &val);
	mu_assert_eq(r, 7, "buf_sleb128 decode worked");
	mu_assert_eq(val, -9019283812387, "buf_sleb128 right val");
	rz_buf_free(b);

	mu_end;
}

bool test_leb128_correctness(void) {
	st64 val;
	const ut8 *data = (ut8 *)"\xc5\x00";
	const ut8 *buf = rz_leb128(data, 2, &val);
	mu_assert_eq(val, 69, "leb128 decoded");
	mu_assert_ptreq(buf, data + 2, "leb128 decoded");
	mu_end;
}

bool test_buf_uleb128_offset(void) {
	RzBuffer *b = rz_buf_new_with_bytes((ut8 *)"\x00\xef\xfd\x02\xa3\xe0\xd4\xb9\xbf\x86\x02\x80", 12);
	mu_assert_true(rz_buf_seek(b, 5, RZ_BUF_SET, NULL), "seek to 5");
	ut64 offset = 1;
	ut64 val = 0;
	ut64 pos = 0;
	mu_assert_true(rz_buf_read_uleb128_offset(b, &offset, &val), "uleb128 read");
	mu_assert_eq(val, 0xbeef, "uleb128 value");
	mu_assert_eq(offset, 4, "offset moved past the value");
	mu_assert_true(rz_buf_read_uleb128_offset(b, &offset, &val), "uleb128 read");
	mu_assert_eq(val, 9019283812387, "uleb128 value");
	mu_assert_eq(offset, 11, "offset moved past the value");
	mu_assert_true(rz_buf_tell(b, &pos) && pos == 5, "buffer position unchanged");

	// the buffer ends inside the value
	val = 42;
	mu_assert_false(rz_buf_read_uleb128_offset(b, &offset, &val), "truncated uleb128");
	mu_assert_eq(offset, 11, "offset unchanged on failure");
	mu_assert_eq(val, 42, "value unchanged on failure");
	offset = 12;
	mu_assert_false(rz_buf_read_uleb128_offset(b, &offset, &val), "uleb128 past the end");
	mu_assert_eq(offset, 12, "offset unchanged on failure");
	rz_buf_free(b);

	// 0xffffffffffffffff takes 10 bytes, one more bit does not fit 64 bits
	b = rz_buf_new_with_bytes((ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02", 20);
	offset = 0;
	mu_assert_true(rz_buf_read_uleb128_offset(b, &offset, &val), "max uleb128 read");
	mu_assert_eq(val, UT64_MAX, "max uleb128 value");
	mu_assert_eq(offset, 10, "offset moved past the value");
	mu_assert_false(rz_buf_read_uleb128_offset(b, &offset, &val), "uleb128 too big");
	mu_assert_eq(offset, 10, "offset unchanged on failure");
	rz_buf_free(b);
	mu_end;
}

bool test_buf_sleb128_offset(void) {
	RzBuffer *b = rz_buf_new_with_bytes((ut8 *)"\xd3\xc2\x7c\xdd\x9f\xab\xc6\xc0\xf9\x7d\x3f\x40\x80", 13);
	ut64 offset = 0;
	st64 val = 0;
	mu_assert_true(rz_buf_read_sleb128_offset(b, &offset, &val), "sleb128 read");
	mu_assert_eq(val, -0xdead, "sleb128 value");
	mu_assert_eq(offset, 3, "offset moved past the value");
	mu_assert_true(rz_buf_read_sleb128_offset(b, &offset, &val), "sleb128 read");
	mu_assert_eq(val, -9019283812387, "sleb128 value");
	mu_assert_eq(offset, 10, "offset moved past the value");
	mu_assert_true(rz_buf_read_sleb128_offset(b, &offset, &val), "sleb128 read");
	mu_assert_eq(val, 63, "sleb128 value");
	mu_assert_true(rz_buf_read_sleb128_offset(b, &offset, &val), "sleb128 read");
	mu_assert_eq(val, -64, "sleb128 value");
	mu_assert_eq(offset, 12, "offset moved past the value");
	mu_assert_false(rz_buf_read_sleb128_offset(b, &offset, &val), "truncated sleb128");
	mu_assert_eq(offset, 12, "offset unchanged on failure");
	rz_buf_free(b);
	mu_end;
}

bool test_buf_sleb128_overlong(void) {
	// 11 bytes: the last one would be shifted by 70 bits
	RzBuffer *b = rz_buf_new_with_bytes((ut8 *)"\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x00", 11);
	ut64 offset = 0;
	st64 val = 0;
	mu_assert_false(rz_buf_read_sleb128_offset(b, &offset, &val), "overlong sleb128 rejected");
	mu_assert_eq(offset, 0, "offset unchanged on failure");
	rz_buf_free(b);
	b = rz_buf_new_with_bytes((ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f", 11);
	mu_assert_false(rz_buf_read_sleb128_offset(b, &offset, &val), "overlong negative sleb128 rejected");
	rz_buf_free(b);
	// 10 bytes is the longest valid encoding
	b = rz_buf_new_with_bytes((ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f", 10);
	mu_assert_true(rz_buf_read_sleb128_offset(b, &offset, &val), "10-byte sleb128 read");
	mu_assert_eq(val, -1, "sleb128 value");
	mu_assert_eq(offset, 10, "offset moved past the value");
	rz_buf_free(b);
	mu_end;
}

bool test_buf_write_uleb128_offset(void) {
	const ut64 values[] = { 0, 1, 0x7f, 0x80, 0xbeef, 9019283812387, UT64_MAX };
	const ut64 sizes[] = { 1, 1, 1, 2, 3, 7, 10 };
	RzBuffer *b = rz_buf_new_empty(0);
	ut64 offset = 0;
	ut64 expected = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(values); i++) {
		mu_assert_true(rz_buf_write_uleb128_offset(b, &offset, values[i]), "uleb128 written");
		expected += sizes[i];
		mu_assert_eq(offset, expected, "offset moved past the shortest encoding");
	}
	offset = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(values); i++) {
		ut64 val = 0;
		mu_assert_true(rz_buf_read_uleb128_offset(b, &offset, &val), "uleb128 read back");
		mu_assert_eq(val, values[i], "uleb128 round trip");
	}
	mu_assert_eq(offset, rz_buf_size(b), "every byte read back");

	ut8 bytes[3];
	mu_assert_eq(rz_buf_read_at(b, 5, bytes, sizeof(bytes)), sizeof(bytes), "read encoding");
	mu_assert_memeq(bytes, (ut8 *)"\xef\xfd\x02", sizeof(bytes), "0xbeef encoding");
	rz_buf_free(b);
	mu_end;
}

bool test_buf_write_sleb128_offset(void) {
	const st64 values[] = { 0, 63, 64, -64, -65, -0xdead, -9019283812387, ST64_MAX, ST64_MIN };
	const ut64 sizes[] = { 1, 1, 2, 1, 2, 3, 7, 10, 10 };
	RzBuffer *b = rz_buf_new_empty(0);
	ut64 offset = 0;
	ut64 expected = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(values); i++) {
		mu_assert_true(rz_buf_write_sleb128_offset(b, &offset, values[i]), "sleb128 written");
		expected += sizes[i];
		mu_assert_eq(offset, expected, "offset moved past the shortest encoding");
	}
	offset = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(values); i++) {
		st64 val = 0;
		mu_assert_true(rz_buf_read_sleb128_offset(b, &offset, &val), "sleb128 read back");
		mu_assert_eq(val, values[i], "sleb128 round trip");
	}
	mu_assert_eq(offset, rz_buf_size(b), "every byte read back");

	ut8 bytes[3];
	mu_assert_eq(rz_buf_read_at(b, 7, bytes, sizeof(bytes)), sizeof(bytes), "read encoding");
	mu_assert_memeq(bytes, (ut8 *)"\xd3\xc2\x7c", sizeof(bytes), "-0xdead encoding");
	rz_buf_free(b);
	mu_end;
}

bool test_buf_uleb128_stream(void) {
	// the stream readers move the position past the bytes read, also on failure
	RzBuffer *b = rz_buf_new_with_bytes((ut8 *)"\x80\x80", 2);
	ut64 val;
	ut64 pos = 0;
	mu_assert_eq(rz_buf_uleb128(b, &val), -1, "truncated uleb128");
	mu_assert_true(rz_buf_tell(b, &pos) && pos == 2, "position past the bytes read");
	rz_buf_free(b);
	mu_end;
}

int all_tests() {
	mu_run_test(test_uleb128_small);
	mu_run_test(test_sleb128_small);
	mu_run_test(test_uleb128_big);
	mu_run_test(test_sleb128_big);
	mu_run_test(test_leb128_correctness);
	mu_run_test(test_buf_uleb128_offset);
	mu_run_test(test_buf_sleb128_offset);
	mu_run_test(test_buf_sleb128_overlong);
	mu_run_test(test_buf_write_uleb128_offset);
	mu_run_test(test_buf_write_sleb128_offset);
	mu_run_test(test_buf_uleb128_stream);
	return tests_passed != tests_run;
}

mu_main(all_tests)
