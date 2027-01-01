// SPDX-FileCopyrightText: 2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_core.h>
#include <rz_analysis.h>
#include <omf/omf_common.h>
#include <omf/omf166.h>
#include <omf/omf96.h>
#include <omf/omf166.h>
#include <omf/omf51.h>
#include "../unit/minunit.h"

RZ_API bool rz_core_bin_apply_omf_debug(RZ_BORROW const RzCore *core,
	RZ_BORROW const RzBinFile *binfile);

/**
 * @brief Tests correct parsing of abbreviations and line information of DWARF3 C binary
 */
bool test_omf_get_idx(void) {
	const ut8 buf0[2] = { 0xfd, 0xff };
	const ut8 buf1[2] = { 0x40, 0xff };
	const ut8 buf2[3] = { 0xfc, 0x11, 0xff };
	const ut8 buf3[3] = { 0x7c, 0x11, 0xff };
	size_t offset0 = 0;
	size_t offset1 = 0;
	size_t offset2 = 0;
	size_t offset3 = 0;
	const ut16 x0 = omf_get_idx_offset(&buf0, sizeof(buf0), &offset0);
	mu_assert_eq(x0, 0, "Incorrect return");
	mu_assert_eq(offset0, 0, "Incorrect offset");
	const ut16 x1 = omf_get_idx_offset(&buf1, sizeof(buf1), &offset1);
	mu_assert_eq(x1, 0x40, "Incorrect return");
	mu_assert_eq(offset1, 1, "Incorrect offset");
	const ut16 x2 = omf_get_idx_offset(&buf2, sizeof(buf2), &offset2);
	mu_assert_eq(x2, 0x7c11, "Incorrect return");
	mu_assert_eq(offset2, 2, "Incorrect offset");
	const ut16 x3 = omf_get_idx_offset(&buf3, sizeof(buf3), &offset3);
	mu_assert_eq(x3, 0x7c, "Incorrect return");
	mu_assert_eq(offset3, 1, "Incorrect offset");
	mu_end;
}

/** Verify segment ordering and offsets whose difference cannot fit in int. */
bool test_omf_sort(void) {
	int retval = MU_PASSED;
	OMF_pes low = { .seg_idx = 1, .paddr = 0 };
	OMF_pes high = { .seg_idx = 1, .paddr = UT32_MAX };
	OMF_pes other = { .seg_idx = 2, .paddr = 0 };
	RzPVector *blocks = rz_pvector_new(NULL);

	if (!blocks) {
		mu_cleanup_fail(cleanup, "blocks vector");
	}

	if (omf_cmp_pes(&low, &high, NULL) >= 0) {
		mu_cleanup_fail(cleanup, "low before high");
	}
	if (omf_cmp_pes(&high, &low, NULL) <= 0) {
		mu_cleanup_fail(cleanup, "high after low");
	}
	if (omf_cmp_pes(&low, &low, NULL) != 0) {
		mu_cleanup_fail(cleanup, "equal blocks");
	}

	if (rz_pvector_push(blocks, &other) == NULL) {
		mu_cleanup_fail(cleanup, "blocks other");
	}
	if (rz_pvector_push(blocks, &high) == NULL) {
		mu_cleanup_fail(cleanup, "blocks high");
	}
	if (rz_pvector_push(blocks, &low) == NULL) {
		mu_cleanup_fail(cleanup, "blocks low");
	}
	rz_pvector_sort(blocks, omf_cmp_pes, NULL);

	if (rz_pvector_at(blocks, 0) != &low) {
		mu_cleanup_fail(cleanup, "first offset");
	}
	if (rz_pvector_at(blocks, 1) != &high) {
		mu_cleanup_fail(cleanup, "last offset in segment");
	}
	if (rz_pvector_at(blocks, 2) != &other) {
		mu_cleanup_fail(cleanup, "next segment");
	}
	rz_pvector_free(blocks);

	OMF_symbol sym = { .seg_idx = 1, .offset = 0x0020 };
	ut32 v_eq = 0x00010020;
	ut32 v_lo = 0x00010010;
	ut32 v_hi = 0x00010030;
	mu_assert_eq(find_symbol_by_vaddr32(&v_eq, &sym, NULL), 0, "find_symbol_by_vaddr equal");
	mu_assert_eq(find_symbol_by_vaddr32(&v_lo, &sym, NULL), -1, "find_symbol_by_vaddr less");
	mu_assert_eq(find_symbol_by_vaddr32(&v_hi, &sym, NULL), 1, "find_symbol_by_vaddr greater");

	OMF_symbol sym_hi = { .seg_idx = 0x8000, .offset = 0x0010 };
	ut32 v_hi_eq = 0x80000010;
	mu_assert_eq(find_symbol_by_vaddr32(&v_hi_eq, &sym_hi, NULL), 0, "find_symbol_by_vaddr high seg_idx");
	mu_end;

cleanup:
	rz_pvector_free(blocks);
	mu_cleanup_end;
}

/** Verify OMF51 records with maximum 255-byte names do not overflow stack/heap buffers. */
bool test_omf51_max_name_len(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	// 1) Valid OMF51 header (0x70 DEPLST with "CX51 " at offset 5) + 0xC0 (n=255) + 0x80 THEADR (n=255)
	const size_t rec1_len = 11;
	const size_t rec2_len = 3 + 1 + MAX_NAME_LEN + 1;
	const size_t rec3_len = 3 + 1 + 1 + MAX_NAME_LEN + 1;
	const size_t total = rec1_len + rec2_len + rec3_len;
	ut8 *data = calloc(1, total);
	mu_assert_notnull(data, "alloc omf51 buffer");

	size_t off = 0;
	// Record 1: 0x70 DEPLST, size=8, "CX51 " at offset 5, checksum=0
	data[off++] = 0x70;
	rz_write_le16(data + off, 8);
	off += 2;
	data[off++] = 0x00;
	data[off++] = 0x00;
	memcpy(data + off, "CX51 ", 5);
	off += 5;
	data[off++] = 0x00;

	// Record 2: 0xC0 with n = 255, checksum=0
	data[off++] = OMF51_C0;
	rz_write_le16(data + off, 1 + MAX_NAME_LEN + 1);
	off += 2;
	data[off++] = MAX_NAME_LEN;
	memset(data + off, 'A', MAX_NAME_LEN);
	off += MAX_NAME_LEN;
	data[off++] = 0x00;

	// Record 3: 0x80 THEADR with skipped byte + n = 255, checksum=0
	data[off++] = OMF_THEADR;
	rz_write_le16(data + off, 1 + 1 + MAX_NAME_LEN + 1);
	off += 2;
	data[off++] = 0x00;
	data[off++] = MAX_NAME_LEN;
	memset(data + off, 'B', MAX_NAME_LEN);
	off += MAX_NAME_LEN;
	data[off++] = 0x00;
	mu_assert_eq(off, total, "omf51 total length");

	RzBuffer *buf = rz_buf_new_with_bytes(data, total);
	free(data);
	mu_assert_notnull(buf, "omf51 rz_buf");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "omf51_max_name";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open omf51 max name");
	mu_assert_notnull(bf->o, "omf51 bin object");
	mu_assert_streq(bf->o->plugin->name, "omf", "omf plugin");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// 2) Truncated OMF51 0xC0 claiming n = 255 in a 7-byte record must fail cleanly
	const ut8 trunc[] = {
		0x70, 0x08, 0x00, 0x00, 0x00, 'C', 'X', '5', '1', ' ', 0x00,
		OMF51_C0, 0x04, 0x00, 0xff, 'A', 'B', 0x00
	};
	RzBuffer *tbuf = rz_buf_new_with_bytes(trunc, sizeof(trunc));
	mu_assert_notnull(tbuf, "omf51 truncated rz_buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "omf51_trunc";
	RzBinFile *tbf = rz_bin_open_buf(bin, tbuf, &opt);
	if (tbf) {
		mu_assert_true(RZ_STR_NE(tbf->o->plugin->name, "omf"), "truncated omf51 must not load as omf");
		rz_bin_file_delete(bin, tbf);
	}
	rz_buf_free(tbuf);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

/** Verify OMF166 BLKDEF n=255 post_init and truncated TYPNEW raw_count=0xFFFF are handled safely. */
bool test_omf166_bounds_and_typnew(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	// 1) OMF166 DEPLST ("C166 " at offset 5) + BLKDEF with n = 255 (triggers post_init name copy)
	const size_t rec1_len = 11;
	const size_t blk_payload = 1 + 1 + 1 + MAX_NAME_LEN + 2 + 2 + 1 + 2 + 1 + 1;
	const size_t total = rec1_len + 3 + blk_payload;
	ut8 *data = calloc(1, total);
	mu_assert_notnull(data, "alloc omf166 blkdef buffer");

	size_t off = 0;
	data[off++] = OMF166_DEPLST;
	rz_write_le16(data + off, 8);
	off += 2;
	data[off++] = 0xff; // ITYP_INVOCATION_LINE
	data[off++] = 5;
	memcpy(data + off, "C166 ", 5);
	off += 5;
	data[off++] = 0x00;

	data[off++] = OMF166_BLKDEF;
	rz_write_le16(data + off, (ut16)blk_payload);
	off += 2;
	data[off++] = 0x01; // GroupIndex
	data[off++] = 0x01; // SectionIndex
	data[off++] = MAX_NAME_LEN;
	memset(data + off, 'C', MAX_NAME_LEN);
	off += MAX_NAME_LEN;
	rz_write_le16(data + off, 0x0010); // BlockOffset16
	off += 2;
	rz_write_le16(data + off, 0x0020); // BlockLength16
	off += 2;
	data[off++] = 0x80; // PInfoProcedure
	off += 2; // RESERVED16
	data[off++] = 0x4b; // TI
	data[off++] = 0x00; // checksum
	mu_assert_eq(off, total, "omf166 blkdef total length");

	RzBuffer *buf = rz_buf_new_with_bytes(data, total);
	free(data);
	mu_assert_notnull(buf, "omf166 blkdef rz_buf");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "omf166_blkdef_255";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open omf166 blkdef");
	mu_assert_notnull(bf->o, "omf166 bin object");
	mu_assert_streq(bf->o->plugin->name, "omf", "omf plugin");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// 2) Truncated 15-byte OMF166 TYPNEW record with COMPONENT_LIST_DESCRIPTOR and raw_count = 0xFFFF
	const ut8 typnew_bad[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_TYPNEW, 0x0c, 0x00, 0x20, 0xff, 0xff,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	RzBuffer *tbuf = rz_buf_new_with_bytes(typnew_bad, sizeof(typnew_bad));
	mu_assert_notnull(tbuf, "omf166 typnew rz_buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "omf166_typnew_overflow";
	RzBinFile *tbf = rz_bin_open_buf(bin, tbuf, &opt);
	if (tbf) {
		mu_assert_true(RZ_STR_NE(tbf->o->plugin->name, "omf"), "truncated TYPNEW must not load as omf");
		rz_bin_file_delete(bin, tbf);
	}
	rz_buf_free(tbuf);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static bool open_omf_buf_expect(RzBin *bin, const ut8 *data, size_t len, const char *name, bool expect_omf) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, len);
	mu_assert_notnull(buf, name);
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = name;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	bool is_omf = bf && bf->o && bf->o->plugin && RZ_STR_EQ(bf->o->plugin->name, "omf");
	if (bf) {
		rz_bin_file_delete(bin, bf);
	}
	rz_buf_free(buf);
	if (expect_omf) {
		mu_assert_true(is_omf, name);
	} else {
		mu_assert_false(is_omf, name);
	}
	return true;
}

/** Verify OMF51 BLKDEF, UNKNOWN0/2, GRPDEF+LINNUM92, and truncated record bounds. */
bool test_omf51_records_and_bounds(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	// 1) Valid OMF51 with UNKNOWN0 (0x60), UNKNOWN2 (0x62), GRPDEF (0x9a) + LINNUM92 (0x92)
	const ut8 valid_omf51[] = {
		// 0x70 DEPLST "CX51 "
		0x70, 0x08, 0x00, 0xFF, 0x00, 'C', 'X', '5', '1', ' ', 0x00,
		// 0x60 UNKNOWN0: 11 header bytes + n=4 "near" + chk (total payload = 17, record->size = 17)
		OMF166_UNKNOWN0, 0x11, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x04, 'n', 'e', 'a', 'r', 0x00,
		// 0x62 UNKNOWN2: 4 bytes + n=2 "ok" + chk
		OMF166_UNKNOWN2, 0x08, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 'o', 'k', 0x00,
		// 0x9a GRPDEF: 3 bytes + n=3 "a.c" + n=4 "src/" + 3 trailing bytes + chk
		0x9a, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x03, 'a', '.', 'c', 0x04, 's', 'r', 'c', '/', 0x00, 0x00, 0x00,
		// 0x92 LINNUM92: GroupIndex=1, unk16=0, 1 entry (unk8=0, line=10, unk8_2=0, off=0x10, seg=0) + chk
		0x92, 0x0b, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, valid_omf51, sizeof(valid_omf51), "omf51_valid_records", true), "valid omf51");

	// 2) Truncated THEADR claiming n=255
	const ut8 trunc_theadr[] = {
		0x70, 0x08, 0x00, 0xFF, 0x00, 'C', 'X', '5', '1', ' ', 0x00,
		OMF_THEADR, 0x05, 0x00, 0x00, 0xff, 'X', 'Y', 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, trunc_theadr, sizeof(trunc_theadr), "omf51_trunc_theadr", false), "omf51_trunc_theadr");

	// 3) BLKDEF with GI=0, SI=0 and truncated FrameNumber (< 2 bytes)
	const ut8 blk_trunc_frame[] = {
		0x70, 0x08, 0x00, 0x00, 0x00, 'C', 'X', '5', '1', ' ', 0x00,
		OMF166_BLKDEF, 0x03, 0x00, 0x00, 0x00, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, blk_trunc_frame, sizeof(blk_trunc_frame), "omf51_blk_trunc_frame", false), "omf51_blk_trunc_frame");

	// 4) BLKDEF with GI=0, SI=0, FrameNumber present, truncated before n (ct >= limit)
	const ut8 blk_trunc_n[] = {
		0x70, 0x08, 0x00, 0x00, 0x00, 'C', 'X', '5', '1', ' ', 0x00,
		OMF166_BLKDEF, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, blk_trunc_n, sizeof(blk_trunc_n), "omf51_blk_trunc_n", false), "omf51_blk_trunc_n");

	// 5) BLKDEF with n > remaining
	const ut8 blk_trunc_name[] = {
		0x70, 0x08, 0x00, 0x00, 0x00, 'C', 'X', '5', '1', ' ', 0x00,
		OMF166_BLKDEF, 0x04, 0x00, 0x01, 0x01, 0xff, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, blk_trunc_name, sizeof(blk_trunc_name), "omf51_blk_trunc_name", false), "omf51_blk_trunc_name");

	// 6) BLKDEF with < 7 bytes remaining after name
	const ut8 blk_trunc_tail[] = {
		0x70, 0x08, 0x00, 0x00, 0x00, 'C', 'X', '5', '1', ' ', 0x00,
		OMF166_BLKDEF, 0x06, 0x00, 0x01, 0x01, 0x01, 'A', 0x00, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, blk_trunc_tail, sizeof(blk_trunc_tail), "omf51_blk_trunc_tail", false), "omf51_blk_trunc_tail");

	// 7) UNKNOWN0 (0x60) with truncated string (n > limit - left)
	const ut8 unk0_trunc[] = {
		0x70, 0x08, 0x00, 0x00, 0x00, 'C', 'X', '5', '1', ' ', 0x00,
		OMF166_UNKNOWN0, 0x10, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xff, 'A', 'B', 'C', 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, unk0_trunc, sizeof(unk0_trunc), "omf51_unk0_trunc", false), "omf51_unk0_trunc");

	// 8) 0x84 section record with all fixed fields present but a truncated name.
	const ut8 section_trunc_name[] = {
		0x70, 0x08, 0x00, 0xff, 0x00, 'C', 'X', '5', '1', ' ', 0x00,
		0x84, 0x10, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xff, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, section_trunc_name, sizeof(section_trunc_name), "omf51_section_trunc_name", false), "omf51_section_trunc_name");

	// 9) GRPDEF with a truncated group name, then with a valid name and truncated path.
	const ut8 group_trunc_name[] = {
		0x70, 0x08, 0x00, 0xff, 0x00, 'C', 'X', '5', '1', ' ', 0x00,
		0x9a, 0x08, 0x00, 0x01, 0x00, 0x00, 0xff, 'a', 'b', 'c', 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, group_trunc_name, sizeof(group_trunc_name), "omf51_group_trunc_name", false), "omf51_group_trunc_name");

	const ut8 group_trunc_path[] = {
		0x70, 0x08, 0x00, 0xff, 0x00, 'C', 'X', '5', '1', ' ', 0x00,
		0x9a, 0x0a, 0x00, 0x01, 0x00, 0x00, 0x01, 'a', 0xff, 's', 'r', 'c', 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, group_trunc_path, sizeof(group_trunc_path), "omf51_group_trunc_path", false), "omf51_group_trunc_path");

	// 10) INCLUDES with a truncated name: parsed only in debug builds.
	const ut8 includes_trunc_name[] = {
		0x70, 0x08, 0x00, 0xff, 0x00, 'C', 'X', '5', '1', ' ', 0x00,
		OMF166_INCLUDES, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0xff, 'a', 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, includes_trunc_name, sizeof(includes_trunc_name), "omf51_includes_trunc_name", !RZ_BUILD_DEBUG), "omf51_includes_trunc_name");

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

/** Verify OMF166 TYPNEW descriptors, pointer nesting/cycles, linnum filenames, and record bounds. */
bool test_omf166_records_and_bounds(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	// 1) Valid OMF166 covering THEADR, GLBDEF, COMENT+LINNUM (exact filename preservation),
	//    UNKNOWN0/INCLUDES/UNKNOWN2/UNKNOWN3, and TYPNEW (COMPONENT_LIST, POINTER attrib
	//    1/2/4/8/unknown, pointer-to-pointer, self-cyclic pointer, ARRAY, FUNCTION, STRUCT_UNION)
	const ut8 valid_omf166[] = {
		// DEPLST "C166 "
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		// THEADR "mod"
		OMF166_THEADR, 0x05, 0x00, 0x03, 'm', 'o', 'd', 0x00,
		// COMMENT (0x88): ComTyp(0x4b, 0x51) + "foo.c" + non-zero valid checksum (0xff)
		// Sum: 0x88 + 0x08 + 0x00 + 0x4b + 0x51 + 'f' + 'o' + 'o' + '.' + 'c' + 0xff == 0x400 (0 mod 256)
		OMF166_COMMENT, 0x08, 0x00, 0x4b, 0x51, 'f', 'o', 'o', '.', 'c', 0xff,
		OMF166_LINNUM, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x10, 0x00, 0x00,
		// GLBDEF: base=0x00010000, sym "s1" off=0x0010, rep=0x10, ti=0x4b
		OMF166_GLBDEF, 0x0c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 's', '1', 0x10, 0x00, 0x10, 0x4b, 0x00,
		// UNKNOWN0 (0x60)
		OMF166_UNKNOWN0, 0x11, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x04, 'n', 'e', 'a', 'r', 0x00,
		// INCLUDES (0x61): 6 bytes + n=3 "a.h" + chk
		OMF166_INCLUDES, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 'a', '.', 'h', 0x00,
		// UNKNOWN2 (0x62): 4 bytes + n=2 "u2" + chk
		OMF166_UNKNOWN2, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 'u', '2', 0x00,
		// UNKNOWN3 (0x63): 4 bytes + n=2 "u3" + padding to 15 bytes
		OMF166_UNKNOWN3, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 'u', '3', 0x00, 0x00, 0x00, 0x00, 0x00,
		// TYPNEW TI=0x80: COMPONENT_LIST_DESCRIPTOR count=1, comp(ti=0x4b, off=0, res=0, rep=0, pos=0, n=1 "m")
		OMF166_TYPNEW, 0x0e, 0x00, 0x20, 0x01, 0x00, 0x4b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 'm', 0x00,
		// TYPNEW TI=0x81..0x84: POINTER_DESCRIPTOR attrib=1, 2, 4, 8 (ti=0x44 -> int, and ti=0x00 -> void)
		OMF166_TYPNEW, 0x07, 0x00, 0x21, 0x02, 0x01, 0x00, 0x00, 0x44, 0x00,
		OMF166_TYPNEW, 0x07, 0x00, 0x21, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00,
		OMF166_TYPNEW, 0x07, 0x00, 0x21, 0x04, 0x04, 0x00, 0x00, 0x44, 0x00,
		OMF166_TYPNEW, 0x07, 0x00, 0x21, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00,
		// TYPNEW TI=0x85..0x88: ARRAY_DESCRIPTOR referencing TI 0x81, 0x82, 0x83, 0x84
		OMF166_TYPNEW, 0x0a, 0x00, 0x22, 0x01, 0x00, 0x81, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
		OMF166_TYPNEW, 0x0a, 0x00, 0x22, 0x01, 0x00, 0x82, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
		OMF166_TYPNEW, 0x0a, 0x00, 0x22, 0x01, 0x00, 0x83, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
		OMF166_TYPNEW, 0x0a, 0x00, 0x22, 0x01, 0x00, 0x84, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
		// TYPNEW TI=0x89: FUNCTION_DESCRIPTOR
		OMF166_TYPNEW, 0x07, 0x00, 0x23, 0x01, 0x44, 0x00, 0x80, 0x00, 0x00,
		// TYPNEW TI=0x8a: STRUCT_UNION_DESCRIPTOR tag="st"
		OMF166_TYPNEW, 0x0c, 0x00, 0x24, 0x01, 0x04, 0x00, 0x00, 0x00, 0x80, 0x00, 0x02, 's', 't', 0x00,
		// TYPNEW TI=0x8b: POINTER_DESCRIPTOR attrib=1 -> TI=0x81 (pointer-to-pointer, avoids snprintf overlap UB)
		OMF166_TYPNEW, 0x07, 0x00, 0x21, 0x02, 0x01, 0x00, 0x00, 0x81, 0x00,
		// TYPNEW TI=0x8c: ARRAY_DESCRIPTOR referencing TI=0x8b ("int * * array[4]")
		OMF166_TYPNEW, 0x0a, 0x00, 0x22, 0x01, 0x00, 0x8b, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
		// TYPNEW TI=0x8d: self-cyclic POINTER_DESCRIPTOR attrib=1 -> TI=0x8d (must hit depth cap)
		OMF166_TYPNEW, 0x07, 0x00, 0x21, 0x02, 0x01, 0x00, 0x00, 0x8d, 0x00,
		// TYPNEW TI=0x8e: ARRAY_DESCRIPTOR referencing cyclic TI=0x8d
		OMF166_TYPNEW, 0x0a, 0x00, 0x22, 0x01, 0x00, 0x8d, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
		// TYPNEW TI=0x8f: POINTER_DESCRIPTOR with unknown attrib=0 -> TI=0x44
		OMF166_TYPNEW, 0x07, 0x00, 0x21, 0x02, 0x00, 0x00, 0x00, 0x44, 0x00,
		// TYPNEW TI=0x90: ARRAY_DESCRIPTOR referencing TI=0x8f ("int array[4]")
		OMF166_TYPNEW, 0x0a, 0x00, 0x22, 0x01, 0x00, 0x8f, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00
	};
	RzBuffer *vbuf = rz_buf_new_with_bytes(valid_omf166, sizeof(valid_omf166));
	mu_assert_notnull(vbuf, "valid_omf166 buf");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "omf166_valid_records";
	RzBinFile *vbf = rz_bin_open_buf(bin, vbuf, &opt);
	mu_assert_notnull(vbf, "open valid_omf166");
	mu_assert_streq(vbf->o->plugin->name, "omf", "valid_omf166 plugin");

	// Verify load_linnum_data preserved full filename ("foo.c") without truncating the last char
	const rz_bin_omf_base_obj *base_obj = vbf->o->bin_obj;
	mu_assert_notnull(base_obj, "omf base_obj");
	const rz_bin_omf166_obj *omf166 = base_obj->target_obj;
	mu_assert_notnull(omf166, "omf166 target_obj");
	mu_assert_eq(rz_pvector_len(omf166->linnums_vec), 1, "one linnum entry");
	const OMF_linnums *ln = rz_pvector_at(omf166->linnums_vec, 0);
	mu_assert_notnull(ln, "linnum entry");
	mu_assert_streq(ln->filename, "foo.c", "load_linnum_data must preserve last filename char");

	// Verify nested pointer-to-pointer label and cyclic pointer termination
	bool found = false;
	const OMF_type *arr_pp = ht_up_find(omf166->ht_types, 0x8c, &found);
	mu_assert_true(found && arr_pp, "array of pointer-to-pointer type found");
	mu_assert_streq(arr_pp->label, "int * * array[4]", "pointer-to-pointer formatted without overlap UB");
	const OMF_type *arr_cyc = ht_up_find(omf166->ht_types, 0x8e, &found);
	mu_assert_true(found && arr_cyc && arr_cyc->label, "array of cyclic pointer terminated safely");
	const OMF_type *arr_unk = ht_up_find(omf166->ht_types, 0x90, &found);
	mu_assert_true(found && arr_unk, "array of unknown-attrib pointer found");
	mu_assert_streq(arr_unk->label, "int array[4]", "unknown pointer attrib formatted safely");

	rz_bin_file_delete(bin, vbf);
	rz_buf_free(vbuf);

	// 2) Truncated GLBDEF string & truncated tail (< 3 bytes) + short DEBSYM frame_method=0
	const ut8 glb_trunc_str[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_GLBDEF, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0xff, 'A', 'B', 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, glb_trunc_str, sizeof(glb_trunc_str), "omf166_glb_trunc_str", true), "omf166_glb_trunc_str");

	const ut8 glb_trunc_tail[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_GLBDEF, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 's', '1', 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, glb_trunc_tail, sizeof(glb_trunc_tail), "omf166_glb_trunc_tail", true), "omf166_glb_trunc_tail");

	const ut8 debsym_short[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_DEBSYM, 0x04, 0x00, 0x00, 0x01, 0x02, 0x00,
		OMF166_MODEND, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, debsym_short, sizeof(debsym_short), "omf166_debsym_short", false), "omf166_debsym_short");

	// 3) Truncated BLKDEF (GI=0, SI=0 missing FrameNumber; truncated name; truncated < 7 tail even with trailing record)
	const ut8 blk166_frame[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_BLKDEF, 0x03, 0x00, 0x00, 0x00, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, blk166_frame, sizeof(blk166_frame), "omf166_blk_frame", false), "omf166_blk_frame");

	const ut8 blk166_name[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_BLKDEF, 0x04, 0x00, 0x01, 0x01, 0xff, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, blk166_name, sizeof(blk166_name), "omf166_blk_name", false), "omf166_blk_name");

	const ut8 blk166_tail[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_BLKDEF, 0x06, 0x00, 0x01, 0x01, 0x01, 'A', 0x00, 0x00,
		// Trailing record proves per-record limit prevents cross-record over-read
		OMF166_MODEND, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, blk166_tail, sizeof(blk166_tail), "omf166_blk_tail", false), "omf166_blk_tail");

	// 4) Truncated DEPLST (iTyp != 0xff with < 5 bytes, and truncated pathname, with trailing record)
	const ut8 deplst_trunc1[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_DEPLST, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
		OMF166_MODEND, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, deplst_trunc1, sizeof(deplst_trunc1), "omf166_deplst_trunc1", true), "omf166_deplst_trunc1");

	const ut8 deplst_trunc2[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_DEPLST, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, deplst_trunc2, sizeof(deplst_trunc2), "omf166_deplst_trunc2", true), "omf166_deplst_trunc2");

	// 5) Truncated INCLUDES (0x61) with trailing record & UNKNOWN0 (0x60)
	const ut8 inc_trunc[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_INCLUDES, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
		OMF166_MODEND, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, inc_trunc, sizeof(inc_trunc), "omf166_inc_trunc", true), "omf166_inc_trunc");

	const ut8 unk0_166_trunc[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_UNKNOWN0, 0x10, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xff, 'A', 'B', 'C', 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, unk0_166_trunc, sizeof(unk0_166_trunc), "omf166_unk0_trunc", false), "omf166_unk0_trunc");

	// COMMENT with both comment-type bytes but no separate checksum byte.
	const ut8 comment_no_checksum[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_COMMENT, 0x02, 0x00, 0x4b, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, comment_no_checksum, sizeof(comment_no_checksum), "omf166_comment_no_checksum", false), "omf166_comment_no_checksum");

	// These diagnostic-only records may be malformed without rejecting the object.
	const ut8 unk2_short[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_UNKNOWN2, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, unk2_short, sizeof(unk2_short), "omf166_unk2_short", true), "omf166_unk2_short");

	const ut8 unk2_trunc_name[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_UNKNOWN2, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, unk2_trunc_name, sizeof(unk2_trunc_name), "omf166_unk2_trunc_name", true), "omf166_unk2_trunc_name");

	const ut8 unk3_trunc_name[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_UNKNOWN3, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, unk3_trunc_name, sizeof(unk3_trunc_name), "omf166_unk3_trunc_name", true), "omf166_unk3_trunc_name");

	const ut8 theadr_trunc_name[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_THEADR, 0x02, 0x00, 0xff, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, theadr_trunc_name, sizeof(theadr_trunc_name), "omf166_theadr_trunc_name", true), "omf166_theadr_trunc_name");

	const ut8 lheadr_trunc_name[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_LHEADR, 0x02, 0x00, 0xff, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, lheadr_trunc_name, sizeof(lheadr_trunc_name), "omf166_lheadr_trunc_name", true), "omf166_lheadr_trunc_name");

	// 6) Truncated TYPNEW variants: COMPONENT_LIST (<2, comp<8, comp bad name), POINTER (<5), ARRAY (<8), FUNCTION (<5), STRUCT_UNION (<7, bad tag)
	const ut8 typ_comp_short[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_TYPNEW, 0x02, 0x00, 0x20, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, typ_comp_short, sizeof(typ_comp_short), "omf166_typ_comp_short", false), "omf166_typ_comp_short");

	const ut8 typ_comp_name[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_TYPNEW, 0x0d, 0x00, 0x20, 0x01, 0x00,
		0x4b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, typ_comp_name, sizeof(typ_comp_name), "omf166_typ_comp_name", false), "omf166_typ_comp_name");

	const ut8 typ_comp_loop_short[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_TYPNEW, 0x16, 0x00, 0x20, 0x02, 0x00,
		0x4b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 'a', 'b', 'c', 'd', 'e',
		0x00, 0x00, 0x00, 0x00, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, typ_comp_loop_short, sizeof(typ_comp_loop_short), "omf166_typ_comp_loop_short", false), "omf166_typ_comp_loop_short");

	const ut8 typ_ptr_short[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_TYPNEW, 0x04, 0x00, 0x21, 0x02, 0x01, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, typ_ptr_short, sizeof(typ_ptr_short), "omf166_typ_ptr_short", false), "omf166_typ_ptr_short");

	const ut8 typ_arr_short[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_TYPNEW, 0x05, 0x00, 0x22, 0x01, 0x00, 0x44, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, typ_arr_short, sizeof(typ_arr_short), "omf166_typ_arr_short", false), "omf166_typ_arr_short");

	const ut8 typ_fn_short[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_TYPNEW, 0x04, 0x00, 0x23, 0x01, 0x44, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, typ_fn_short, sizeof(typ_fn_short), "omf166_typ_fn_short", false), "omf166_typ_fn_short");

	const ut8 typ_su_short[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_TYPNEW, 0x05, 0x00, 0x24, 0x01, 0x04, 0x00, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, typ_su_short, sizeof(typ_su_short), "omf166_typ_su_short", false), "omf166_typ_su_short");

	const ut8 typ_su_tag[] = {
		OMF166_DEPLST, 0x08, 0x00, 0xff, 0x05, 'C', '1', '6', '6', ' ', 0x00,
		OMF166_TYPNEW, 0x0a, 0x00, 0x24, 0x01, 0x04, 0x00, 0x00, 0x00, 0x80, 0x00, 0xff, 0x00
	};
	mu_assert_true(open_omf_buf_expect(bin, typ_su_tag, sizeof(typ_su_tag), "omf166_typ_su_tag", false), "omf166_typ_su_tag");

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

/** Verify map cleanup when a data block references a missing OMF96 section.
 * Run under a leak checker to detect maps lost on this error path.
 */
bool test_omf96_maps_missing_section(void) {
	int retval = MU_PASSED;
	OMF1_1_sections section = { .vaddr = 0x1000 };
	OMF_lnames name = { .name = "DATA" };
	OMF_pes first = { .seg_idx = 1, .paddr = 0x20, .offset = 4, .size = 8 };
	OMF_pes last = { .seg_idx = 1, .paddr = 0x30, .offset = 16, .size = 4 };
	rz_bin_omf96_obj obj = { 0 };
	RzPVector *maps = NULL;
	obj.sections_vec = rz_pvector_new(NULL);
	obj.lnames_vec = rz_pvector_new(NULL);
	obj.pe_vec = rz_pvector_new(NULL);
	if (!obj.sections_vec || !obj.lnames_vec || !obj.pe_vec) {
		mu_cleanup_fail(cleanup, "OMF96 vectors");
	}
	if (!rz_pvector_push(obj.sections_vec, &section) ||
		!rz_pvector_push(obj.lnames_vec, &name) ||
		!rz_pvector_push(obj.pe_vec, &first) ||
		!rz_pvector_push(obj.pe_vec, &last)) {
		mu_cleanup_fail(cleanup, "populate OMF96 vectors");
	}

	maps = omf96_maps(&obj);
	if (!maps || rz_pvector_len(maps) != 2) {
		mu_cleanup_fail(cleanup, "maps for valid sections");
	}
	const RzBinMap *map = rz_pvector_at(maps, 0);
	if (!map || map->paddr != first.paddr || map->vaddr != section.vaddr + first.offset ||
		map->psize != first.size) {
		mu_cleanup_fail(cleanup, "first map contents");
	}
	rz_pvector_free(maps);

	// The second block has no section; the first map must also be freed.
	last.seg_idx = 2;
	maps = omf96_maps(&obj);
	if (maps) {
		mu_cleanup_fail(cleanup, "reject missing section");
	}

cleanup:
	rz_pvector_free(maps);
	rz_pvector_free(obj.pe_vec);
	rz_pvector_free(obj.lnames_vec);
	rz_pvector_free(obj.sections_vec);
	mu_cleanup_end;
}

/** Verify rejection and cleanup of a GRPDEF record with a zero name index.
 * Run under a leak checker to detect the group lost on this error path.
 */
bool test_omf96_grpdef_zero_index(void) {
	int retval = MU_PASSED;
	OMF_lnames name = { .name = "DGROUP" };
	OMF1_1_sections section = { .seg_name_idx = 0 };
	const ut8 valid[] = { OMF_GRPDEF, 4, 0, 1, 0xFF, 1, 0x61 };
	const ut8 invalid[] = { OMF_GRPDEF, 4, 0, 0, 0xFF, 1, 0x62 };
	OMF_record record = { .type = OMF_GRPDEF, .size = 4, .checksum = 0x61 };
	rz_bin_omf96_obj obj = { 0 };
	obj.lnames_vec = rz_pvector_new(NULL);
	obj.sections_vec = rz_pvector_new(NULL);
	obj.groups_vec = rz_pvector_new(free);
	if (!obj.lnames_vec || !obj.sections_vec || !obj.groups_vec) {
		mu_cleanup_fail(cleanup, "OMF96 vectors");
	}
	if (!rz_pvector_push(obj.lnames_vec, &name) ||
		!rz_pvector_push(obj.sections_vec, &section)) {
		mu_cleanup_fail(cleanup, "populate OMF96 vectors");
	}
	if (!rz_bin_format_omf96_load_omf_content(&obj, &record, valid, 0, sizeof(valid)) ||
		rz_pvector_len(obj.groups_vec) != 1) {
		mu_cleanup_fail(cleanup, "load valid group");
	}
	const OMF_group *group = rz_pvector_at(obj.groups_vec, 0);
	if (!group || group->index != 1 || group->count != 1 || group->sections[0] != 1) {
		mu_cleanup_fail(cleanup, "valid group contents");
	}

	record.checksum = 0x62;
	if (rz_bin_format_omf96_load_omf_content(&obj, &record, invalid, 0, sizeof(invalid))) {
		mu_cleanup_fail(cleanup, "reject zero group index");
	}
	if (rz_pvector_len(obj.groups_vec) != 1 || rz_pvector_at(obj.groups_vec, 0) != group) {
		mu_cleanup_fail(cleanup, "preserve previously loaded group");
	}

cleanup:
	rz_pvector_free(obj.groups_vec);
	rz_pvector_free(obj.sections_vec);
	rz_pvector_free(obj.lnames_vec);
	mu_cleanup_end;
}

/** Verify OMF166 structure contents and release the returned tree. */
bool test_omf166_structure(void) {
	int retval = MU_PASSED;
	OMF_lnames name = { .name = "DATA" };
	OMF_sections first = { .SegmentNumber8 = 1, .offset = 16, .Seclen = 8, .Type = 1 };
	OMF_sections second = { .SegmentNumber8 = 2, .offset = 32, .Seclen = 4, .Type = 2 };
	rz_bin_omf166_obj obj = { .bits = 16, .cpu = CPU_C166 };
	RzStructuredData *info = NULL;
	char *text = NULL;
	RzJson *json = NULL;
	obj.interrupts = rz_vector_new(sizeof(ut64), NULL, NULL);
	obj.lnames_vec = rz_pvector_new(NULL);
	obj.sections_vec = rz_pvector_new(NULL);
	if (!obj.interrupts || !obj.lnames_vec || !obj.sections_vec) {
		mu_cleanup_fail(cleanup, "OMF166 vectors");
	}
	if (!rz_pvector_push(obj.lnames_vec, &name) ||
		!rz_pvector_push(obj.sections_vec, &first) ||
		!rz_pvector_push(obj.sections_vec, &second)) {
		mu_cleanup_fail(cleanup, "populate OMF166 vectors");
	}
	info = omf166_structure(&obj);
	if (!info) {
		mu_cleanup_fail(cleanup, "OMF166 structure");
	}
	text = rz_structured_data_to_json(info);
	if (!text || !(json = rz_json_parse(text))) {
		mu_cleanup_fail(cleanup, "serialize OMF166 structure");
	}
	const RzJson *cpu = rz_json_get(json, "cpu");
	const RzJson *bits = rz_json_get(json, "bits");
	const RzJson *count = rz_json_get_path(json, ".omf166.num_sections");
	const RzJson *sections = rz_json_get_path(json, ".omf166.sections");
	if (!cpu || cpu->type != RZ_JSON_STRING || strcmp(cpu->str_value, "c166-generic") != 0 ||
		!bits || bits->type != RZ_JSON_INTEGER || bits->num.u_value != 16 ||
		!count || count->type != RZ_JSON_INTEGER || count->num.u_value != 2 ||
		!sections || sections->type != RZ_JSON_ARRAY || sections->children.count != 2) {
		mu_cleanup_fail(cleanup, "OMF166 metadata");
	}
	const RzJson *first_addr = rz_json_get_path(json, ".omf166.sections[0].vaddr");
	const RzJson *second_addr = rz_json_get_path(json, ".omf166.sections[1].vaddr");
	const RzJson *first_type = rz_json_get_path(json, ".omf166.sections[0].type");
	const RzJson *second_type = rz_json_get_path(json, ".omf166.sections[1].type");
	const RzJson *section_name = rz_json_get_path(json, ".omf166.sections[0].name");
	if (!first_addr || first_addr->type != RZ_JSON_INTEGER || first_addr->num.u_value != 0x10010 ||
		!second_addr || second_addr->type != RZ_JSON_INTEGER || second_addr->num.u_value != 0x20020 ||
		!first_type || first_type->type != RZ_JSON_STRING || strcmp(first_type->str_value, "DATA") ||
		!second_type || second_type->type != RZ_JSON_STRING || strcmp(second_type->str_value, "CODE") ||
		!section_name || section_name->type != RZ_JSON_STRING || strcmp(section_name->str_value, "DATA_DATA")) {
		mu_cleanup_fail(cleanup, "OMF166 section contents");
	}

cleanup:
	rz_json_free(json);
	free(text);
	rz_structured_data_free(info);
	rz_pvector_free(obj.sections_vec);
	rz_pvector_free(obj.lnames_vec);
	rz_vector_free(obj.interrupts);
	mu_cleanup_end;
}

/** Verify that OMF166 types with missing component lists are skipped.
 * Run under a leak checker to detect discarded struct and union base types.
 */
bool test_omf166_types_missing_components(void) {
	int retval = MU_PASSED;
	OMF_type components = { .index = 1, .descr_type = COMPONENT_LIST_DESCRIPTOR };
	OMF_type valid = {
		.index = 2,
		.descr_type = STRUCT_UNION_DESCRIPTOR,
		.descriptor.struct_union = {
			.is_struct = true,
			.tagname = "omf_valid",
			.member_ti = 1,
		},
	};
	OMF_type missing_struct = {
		.index = 3,
		.descr_type = STRUCT_UNION_DESCRIPTOR,
		.descriptor.struct_union = {
			.is_struct = true,
			.tagname = "omf_missing_struct",
			.member_ti = 0xFF,
		},
	};
	OMF_type missing_union = {
		.index = 4,
		.descr_type = STRUCT_UNION_DESCRIPTOR,
		.descriptor.struct_union = {
			.is_struct = false,
			.tagname = "omf_missing_union",
			.member_ti = 0xFF,
		},
	};
	rz_bin_omf166_obj obj = { .bits = 16, .modinfo = 1 };
	rz_bin_omf_base_obj base = {
		.target_obj = &obj,
		.get_bits = rz_bin_omf166_get_bits,
	};
	RzBinInfo info = { .rclass = "OMF166" };
	RzBinSourceLineInfo lines = { 0 };
	RzBinObject binobj = { .bin_obj = &base, .info = &info, .lines = &lines };
	RzBinFile binfile = { .o = &binobj };
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzBinFile *previous = core->bin->cur;
	obj.ht_types = ht_up_new(NULL, NULL);
	obj.sections_vec = rz_pvector_new(NULL);
	obj.blocks_vec = rz_pvector_new(NULL);
	if (!obj.ht_types || !obj.sections_vec || !obj.blocks_vec) {
		mu_cleanup_fail(cleanup, "OMF166 storage");
	}
	if (!ht_up_insert(obj.ht_types, components.index, &components) ||
		!ht_up_insert(obj.ht_types, valid.index, &valid) ||
		!ht_up_insert(obj.ht_types, missing_struct.index, &missing_struct) ||
		!ht_up_insert(obj.ht_types, missing_union.index, &missing_union)) {
		mu_cleanup_fail(cleanup, "populate OMF166 types");
	}
	if (!rz_config_set(core->config, "asm.arch", "c166")) {
		mu_cleanup_fail(cleanup, "select C166 architecture");
	}
	core->bin->cur = &binfile;
	if (!rz_core_bin_apply_omf_debug(core, &binfile)) {
		mu_cleanup_fail(cleanup, "apply OMF166 debug types");
	}
	const RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	const RzBaseType *loaded = rz_type_db_get_base_type(typedb, "omf_valid");
	if (!loaded || loaded->kind != RZ_BASE_TYPE_KIND_STRUCT) {
		mu_cleanup_fail(cleanup, "import type with a valid component list");
	}
	if (rz_type_db_get_base_type(typedb, "omf_missing_struct") ||
		rz_type_db_get_base_type(typedb, "omf_missing_union")) {
		mu_cleanup_fail(cleanup, "skip struct and union with missing component lists");
	}

cleanup:
	core->bin->cur = previous;
	ht_up_free(obj.ht_types);
	rz_pvector_free(obj.blocks_vec);
	rz_pvector_free(obj.sections_vec);
	rz_core_free(core);
	mu_cleanup_end;
}

/** Verify symbol lookup for segment addresses with bit 31 set. */
bool test_omf51_high_frame_address(void) {
	int retval = MU_PASSED;
	void **it;
	OMF_blocks block = {
		.FrameNumber = 0x8000,
		.BlockOffset16 = 0x1234,
		.BlockLength16 = 16,
	};
	OMF_symbol symbol = { .seg_idx = 0x8000, .offset = 0x1234 };
	const ut64 addr = 0x80001234;
	const ut64 next = 0x80001235;
	const ut64 previous = 0x80001233;
	const ut64 above_32_bits = 0x180001234;
	mu_assert_eq(find_symbol_by_vaddr64(&addr, &symbol, NULL), 0, "matching address");
	mu_assert("next address", find_symbol_by_vaddr64(&next, &symbol, NULL) > 0);
	mu_assert("previous address", find_symbol_by_vaddr64(&previous, &symbol, NULL) < 0);
	mu_assert("full 64-bit address", find_symbol_by_vaddr64(&above_32_bits, &symbol, NULL) > 0);

	rz_bin_omf51_obj obj = { 0 };
	obj.linnums_vec = rz_pvector_new(NULL);
	obj.blocks_vec = rz_pvector_new(NULL);
	obj.symbols_vec = rz_pvector_new(NULL);
	if (!obj.linnums_vec || !obj.blocks_vec || !obj.symbols_vec) {
		mu_cleanup_fail(cleanup, "OMF51 vectors");
	}
	if (!rz_pvector_push(obj.blocks_vec, &block) ||
		!rz_pvector_push(obj.symbols_vec, &symbol)) {
		mu_cleanup_fail(cleanup, "populate OMF51 vectors");
	}
	if (!rz_bin_format_omf51_post_init(&obj)) {
		mu_cleanup_fail(cleanup, "OMF51 post init");
	}
	if (rz_pvector_len(obj.symbols_vec) != 1 ||
		rz_pvector_at(obj.symbols_vec, 0) != &symbol || symbol.size != block.BlockLength16) {
		mu_cleanup_fail(cleanup, "update existing symbol at a high frame address");
	}

cleanup:
	// A failed lookup can append an allocated symbol; the original is on the stack.
	rz_pvector_foreach (obj.symbols_vec, it) {
		if (*it != &symbol) {
			free(*it);
		}
	}
	rz_pvector_free(obj.symbols_vec);
	rz_pvector_free(obj.blocks_vec);
	rz_pvector_free(obj.linnums_vec);
	mu_cleanup_end;
}

bool all_tests() {
	srand(time(0));
	mu_run_test(test_omf_get_idx);
	mu_run_test(test_omf_sort);
	mu_run_test(test_omf51_max_name_len);
	mu_run_test(test_omf166_bounds_and_typnew);
	mu_run_test(test_omf51_records_and_bounds);
	mu_run_test(test_omf166_records_and_bounds);
	mu_run_test(test_omf96_maps_missing_section);
	mu_run_test(test_omf96_grpdef_zero_index);
	mu_run_test(test_omf166_structure);
	mu_run_test(test_omf166_types_missing_components);
	mu_run_test(test_omf51_high_frame_address);
	return tests_passed != tests_run;
}

mu_main(all_tests)
