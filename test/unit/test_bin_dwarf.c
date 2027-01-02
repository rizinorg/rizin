// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_bin_dwarf.h>
#include <rz_util.h>
#include "../../librz/bin/dwarf/macro.h"
#include "../../librz/bin/dwarf/endian_reader.h"
#include "minunit.h"

static void buf_append_u8(RzBuffer *b, ut8 v) {
	rz_buf_append_bytes(b, &v, 1);
}

static void buf_append_le16(RzBuffer *b, ut16 v) {
	ut8 tmp[2];
	rz_write_le16(tmp, v);
	rz_buf_append_bytes(b, tmp, sizeof(tmp));
}

static void buf_append_le32(RzBuffer *b, ut32 v) {
	ut8 tmp[4];
	rz_write_le32(tmp, v);
	rz_buf_append_bytes(b, tmp, sizeof(tmp));
}

static void buf_append_le64(RzBuffer *b, ut64 v) {
	ut8 tmp[8];
	rz_write_le64(tmp, v);
	rz_buf_append_bytes(b, tmp, sizeof(tmp));
}

static void buf_append_cstr(RzBuffer *b, const char *s) {
	rz_buf_append_bytes(b, (const ut8 *)s, strlen(s) + 1);
}

static RzBinEndianReader *reader_from_buf(RzBuffer *b) {
	ut64 len = rz_buf_size(b);
	ut8 *data = malloc(len ? len : 1);
	if (!data) {
		return NULL;
	}
	if (len && rz_buf_read_at(b, 0, data, len) != (st64)len) {
		free(data);
		return NULL;
	}
	RzBinEndianReader *r = RzBinEndianReader_new(data, len, false, true, NULL);
	if (!r) {
		free(data);
	}
	return r;
}

static bool test_dwarf_endian_reader_overflow(void) {
	ut8 raw[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
	RzBinEndianReader *R = RzBinEndianReader_new(raw, sizeof(raw), false, false, NULL);
	mu_assert_notnull(R, "reader created");

	mu_assert_true(R_seek(R, 4, SEEK_SET), "seek to 4");
	mu_assert_false(R_seek(R, -1, SEEK_SET), "negative SEEK_SET must return false");
	mu_assert_eq(R_tell(R), 4, "failed SEEK_SET leaves offset unchanged");
	mu_assert_false(R_seek(R, 1, SEEK_END), "positive SEEK_END must return false");
	mu_assert_false(R_seek(R, -9, SEEK_END), "underflowing SEEK_END must return false");
	mu_assert_false(R_seek(R, ST64_MIN, SEEK_END), "ST64_MIN SEEK_END must return false");
	mu_assert_false(R_seek(R, -5, SEEK_CUR), "underflowing SEEK_CUR must return false");
	mu_assert_eq(R_tell(R), 4, "failed seeks leave offset unchanged");
	mu_assert_true(R_seek(R, 0, SEEK_END), "SEEK_END 0 lands at length");
	mu_assert_eq(R_tell(R), sizeof(raw), "SEEK_END 0 offset");
	mu_assert_true(R_seek(R, -2, SEEK_END), "valid negative SEEK_END");
	mu_assert_eq(R_tell(R), 6, "SEEK_END -2 lands at 6");
	mu_assert_true(R_seek(R, -2, SEEK_CUR), "valid negative SEEK_CUR");
	mu_assert_eq(R_tell(R), 4, "SEEK_CUR -2 lands at 4");
	mu_assert_true(R_seek(R, 2, SEEK_CUR), "valid positive SEEK_CUR");
	mu_assert_eq(R_tell(R), 6, "SEEK_CUR +2 lands at 6");
	mu_assert_true(R_seek(R, 4, SEEK_SET), "seek back to 4");
	ut64 ovf_len = UT64_MAX - R->offset + 1;

	ut8 out[8] = { 0 };
	mu_assert_false(R_read(R, out, ovf_len), "R_read must reject overflow length");
	mu_assert_eq(R_tell(R), 4, "R_read overflow must leave offset unchanged");

	const ut8 *taken = NULL;
	mu_assert_false(R_take(R, &taken, ovf_len), "R_take must reject overflow length");
	mu_assert_null(taken, "R_take overflow must leave pointer unchanged");
	mu_assert_eq(R_tell(R), 4, "R_take overflow must leave offset unchanged");

	RzBinEndianReader sub = { 0 };
	mu_assert_false(R_split(R, ovf_len, &sub), "R_split must reject overflow length");
	mu_assert_eq(R_tell(R), 4, "R_split overflow must leave offset unchanged");

	RzBinEndianReader blk = { .length = ovf_len };
	mu_assert_false(R_read_block(R, &blk), "R_read_block must reject overflow length");
	mu_assert_eq(R_tell(R), 4, "R_read_block overflow must leave offset unchanged");

	// Offset at UT64_MAX must also be rejected without wrap-around in fixed-width/LEB128/block reads
	R->offset = UT64_MAX;
	mu_assert_false(R_seek(R, 1, SEEK_CUR), "overflowing SEEK_CUR must return false");
	mu_assert_eq(R_tell(R), UT64_MAX, "overflowing SEEK_CUR leaves offset unchanged");
	ut8 v8 = 0;
	ut16 v16 = 0;
	ut32 v32 = 0;
	ut64 v64 = 0;
	st64 s64 = 0;
	const char *cstr = NULL;
	RzBinEndianReader empty_blk = { .length = 0 };
	mu_assert_false(R_read8(R, &v8), "R_read8 at UT64_MAX");
	mu_assert_false(R_read16(R, &v16), "R_read16 at UT64_MAX");
	mu_assert_false(R_read32(R, &v32), "R_read32 at UT64_MAX");
	mu_assert_false(R_read64(R, &v64), "R_read64 at UT64_MAX");
	mu_assert_false(R_read_ule128(R, &v64), "R_read_ule128 at UT64_MAX");
	mu_assert_false(R_read_sle128(R, &s64), "R_read_sle128 at UT64_MAX");
	mu_assert_false(R_read_cstring(R, &cstr), "R_read_cstring at UT64_MAX");
	mu_assert_false(R_read_block(R, &empty_blk), "R_read_block(0) past end");

	// In-bounds reads still succeed
	mu_assert_true(R_seek(R, 0, SEEK_SET), "seek to 0");
	mu_assert_true(R_read(R, out, 2), "R_read 2 bytes");
	mu_assert_eq(out[0], 0x11, "byte 0");
	mu_assert_eq(out[1], 0x22, "byte 1");
	mu_assert_true(R_take(R, &taken, 2), "R_take 2 bytes");
	mu_assert_eq(taken[0], 0x33, "taken 0");
	mu_assert_true(R_split(R, 2, &sub), "R_split 2 bytes");
	mu_assert_eq(sub.length, 2, "split length");
	blk.length = 2;
	mu_assert_true(R_read_block(R, &blk), "R_read_block 2 bytes");
	mu_assert_eq(R_tell(R), sizeof(raw), "consumed all bytes");

	R_free(R);
	mu_end;
}

static bool test_dwarf_endian_reader_cstring(void) {
	// Heap-allocated buffer without NUL terminator so ASan catches any over-read
	ut8 *unterm = malloc(4);
	mu_assert_notnull(unterm, "alloc");
	memcpy(unterm, "ABCD", 4);
	RzBinEndianReader *R = RzBinEndianReader_new(unterm, 4, false, true, NULL);
	mu_assert_notnull(R, "reader created");

	const char *s = NULL;
	mu_assert_false(R_read_cstring(R, &s), "unterminated cstring must fail");
	mu_assert_null(s, "output pointer untouched");
	mu_assert_eq(R_tell(R), 0, "offset unchanged on failure");
	R_free(R);

	ut8 term[4] = { 'A', 'B', '\0', '\0' };
	R = RzBinEndianReader_new(term, sizeof(term), false, false, NULL);
	mu_assert_notnull(R, "reader created");
	mu_assert_true(R_read_cstring(R, &s), "terminated cstring succeeds");
	mu_assert_streq(s, "AB", "string value");
	mu_assert_eq(R_tell(R), 3, "offset after first string");
	mu_assert_true(R_read_cstring(R, &s), "empty terminated cstring succeeds");
	mu_assert_streq(s, "", "empty string value");
	mu_assert_eq(R_tell(R), 4, "offset at end");
	mu_assert_false(R_read_cstring(R, &s), "cstring at EOF fails");
	R_free(R);
	mu_end;
}

static bool test_dwarf_loclists_dump_encoding(void) {
	// .debug_abbrev:
	//   1: DW_TAG_compile_unit (children), DW_AT_low_pc (DW_FORM_addr)
	//   2: DW_TAG_variable (no children), DW_AT_location (DW_FORM_sec_offset)
	const ut8 abbrev_raw[] = {
		1, DW_TAG_compile_unit, DW_CHILDREN_yes,
		DW_AT_low_pc, DW_FORM_addr,
		0, 0,
		2, DW_TAG_variable, DW_CHILDREN_no,
		DW_AT_location, DW_FORM_sec_offset,
		0, 0,
		0
	};
	ut8 *abbrev_copy = rz_mem_dup(abbrev_raw, sizeof(abbrev_raw));
	mu_assert_notnull(abbrev_copy, "abbrev copy");

	RzBuffer *info_buf = rz_buf_new_empty(0);
	mu_assert_notnull(info_buf, "info buf");
	buf_append_le32(info_buf, 0); // CU length placeholder
	buf_append_le16(info_buf, 4); // DWARF v4
	buf_append_le32(info_buf, 0); // abbrev offset
	buf_append_u8(info_buf, 8); // address size
	buf_append_u8(info_buf, 1); // abbrev 1: compile_unit
	buf_append_le64(info_buf, 0x1000); // DW_AT_low_pc
	buf_append_u8(info_buf, 2); // abbrev 2: variable
	buf_append_le32(info_buf, 0); // DW_AT_location -> .debug_loc offset 0
	buf_append_u8(info_buf, 0); // end of CU children
	rz_buf_write_le32_at(info_buf, 0, (ut32)(rz_buf_size(info_buf) - 4));

	RzBuffer *loc_buf = rz_buf_new_empty(0);
	mu_assert_notnull(loc_buf, "loc buf");
	buf_append_le64(loc_buf, 0x0); // begin offset
	buf_append_le64(loc_buf, 0x10); // end offset
	buf_append_le16(loc_buf, 9); // expr length
	buf_append_u8(loc_buf, DW_OP_addr); // operand size comes from the CU encoding
	buf_append_le64(loc_buf, 0x1122334455667788ULL);
	buf_append_le64(loc_buf, 0x10); // second entry begin offset
	buf_append_le64(loc_buf, 0x20); // second entry end offset
	buf_append_le16(loc_buf, 1); // expr length
	buf_append_u8(loc_buf, DW_OP_reg0); // expr byte
	buf_append_le64(loc_buf, 0); // terminator begin
	buf_append_le64(loc_buf, 0); // terminator end

	RzBinDWARF *dw = RZ_NEW0(RzBinDWARF);
	mu_assert_notnull(dw, "dw alloc");
	dw->abbrev = rz_bin_dwarf_abbrev_new(
		RzBinEndianReader_new(abbrev_copy, sizeof(abbrev_raw), false, true, NULL));
	mu_assert_notnull(dw->abbrev, "abbrev parsed");
	dw->info = rz_bin_dwarf_info_from_buf(reader_from_buf(info_buf), dw);
	mu_assert_notnull(dw->info, "info parsed");
	dw->loclists = rz_bin_dwarf_loclists_new(NULL, reader_from_buf(loc_buf));
	mu_assert_notnull(dw->loclists, "loclists created");

	RzBinDwarfCompUnit *cu = rz_vector_head(&dw->info->units);
	mu_assert_notnull(cu, "cu exists");
	RzBinDwarfLocList *ll = rz_bin_dwarf_loclists_get(dw->loclists, NULL, cu, 0);
	mu_assert_notnull(ll, "loclist parsed");

	// Must not trigger ASan stack-use-after-return on dw->info->location_encoding
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	rz_bin_dwarf_loclists_dump(dw->loclists, dw, &sb);
	mu_assert_notnull(strstr(rz_strbuf_get(&sb), "DW_OP_addr 0x1122334455667788"),
		"expression dumped with the CU encoding");
	rz_strbuf_fini(&sb);

	// Must not NULL-dereference when dw->info or dw->info->location_encoding is NULL
	const char *expected_lines = "(0x1000, 0x1010)\t\n\t(0x1010, 0x1020)\t\n";
	RzBinDWARF dw_no_info = { .loclists = dw->loclists };
	rz_strbuf_init(&sb);
	rz_bin_dwarf_loclists_dump(dw->loclists, &dw_no_info, &sb);
	mu_assert_notnull(strstr(rz_strbuf_get(&sb), expected_lines), "ranges dumped without info");
	rz_strbuf_fini(&sb);

	RzBinDwarfInfo empty_info = { 0 };
	RzBinDWARF dw_no_enc = { .loclists = dw->loclists, .info = &empty_info };
	rz_strbuf_init(&sb);
	rz_bin_dwarf_loclists_dump(dw->loclists, &dw_no_enc, &sb);
	mu_assert_notnull(strstr(rz_strbuf_get(&sb), expected_lines), "ranges dumped without location_encoding");
	rz_strbuf_fini(&sb);

	// Also verify missing encoding entry (enc == NULL) still emits newline cleanly
	HtUP /*<ut64, const RzBinDwarfEncoding *>*/ *saved_enc = dw->info->location_encoding;
	dw->info->location_encoding = ht_up_new(NULL, NULL);
	rz_strbuf_init(&sb);
	rz_bin_dwarf_loclists_dump(dw->loclists, dw, &sb);
	mu_assert_notnull(strstr(rz_strbuf_get(&sb), expected_lines), "ranges dumped with missing enc");
	rz_strbuf_fini(&sb);
	ht_up_free(dw->info->location_encoding);
	dw->info->location_encoding = saved_enc;

	rz_buf_free(info_buf);
	rz_buf_free(loc_buf);
	rz_bin_dwarf_free(dw);
	mu_end;
}

static bool test_dwarf_cross_cu_sibling(void) {
	// .debug_abbrev:
	//   1: DW_TAG_compile_unit (children), no attrs
	//   2: DW_TAG_base_type (no children), DW_AT_name (string), DW_AT_sibling (ref_addr)
	//   3: DW_TAG_base_type (no children), DW_AT_name (string)
	//   4: DW_TAG_base_type (children), DW_AT_name (string), DW_AT_sibling (ref_addr)
	const ut8 abbrev_raw[] = {
		1, DW_TAG_compile_unit, DW_CHILDREN_yes,
		0, 0,
		2, DW_TAG_base_type, DW_CHILDREN_no,
		DW_AT_name, DW_FORM_string,
		DW_AT_sibling, DW_FORM_ref_addr,
		0, 0,
		3, DW_TAG_base_type, DW_CHILDREN_no,
		DW_AT_name, DW_FORM_string,
		0, 0,
		4, DW_TAG_base_type, DW_CHILDREN_yes,
		DW_AT_name, DW_FORM_string,
		DW_AT_sibling, DW_FORM_ref_addr,
		0, 0,
		0
	};
	ut8 *abbrev_copy = rz_mem_dup(abbrev_raw, sizeof(abbrev_raw));
	mu_assert_notnull(abbrev_copy, "abbrev copy");

	RzBuffer *info_buf = rz_buf_new_empty(0);
	mu_assert_notnull(info_buf, "info buf");

	// CU 0
	ut64 cu0_start = rz_buf_size(info_buf);
	buf_append_le32(info_buf, 0); // CU0 length placeholder
	buf_append_le16(info_buf, 4); // DWARF v4
	buf_append_le32(info_buf, 0); // abbrev offset
	buf_append_u8(info_buf, 8); // address size
	buf_append_u8(info_buf, 1); // compile_unit
	buf_append_u8(info_buf, 2); // base_type "t0" with cross-CU DW_AT_sibling
	buf_append_cstr(info_buf, "t0");
	ut64 cross_sibling_pos = rz_buf_size(info_buf);
	buf_append_le32(info_buf, 0); // patched to point to CU1's DIE
	buf_append_u8(info_buf, 3); // base_type "t1" (must still be visited)
	buf_append_cstr(info_buf, "t1");
	buf_append_u8(info_buf, 0); // end CU0
	rz_buf_write_le32_at(info_buf, cu0_start, (ut32)(rz_buf_size(info_buf) - cu0_start - 4));

	// CU 1
	ut64 cu1_start = rz_buf_size(info_buf);
	buf_append_le32(info_buf, 0); // CU1 length placeholder
	buf_append_le16(info_buf, 4); // DWARF v4
	buf_append_le32(info_buf, 0); // abbrev offset
	buf_append_u8(info_buf, 8); // address size
	buf_append_u8(info_buf, 1); // compile_unit
	buf_append_u8(info_buf, 4); // base_type "t2" (with child) and valid in-CU DW_AT_sibling
	buf_append_cstr(info_buf, "t2");
	ut64 valid_sibling_pos = rz_buf_size(info_buf);
	buf_append_le32(info_buf, 0); // patched to point to "t3" in CU1
	ut64 cu1_child_off = rz_buf_size(info_buf);
	buf_append_u8(info_buf, 3); // base_type "t2_child" (must be skipped by sibling)
	buf_append_cstr(info_buf, "t2_child");
	buf_append_u8(info_buf, 0); // end t2 children
	ut64 cu1_t3_off = rz_buf_size(info_buf);
	buf_append_u8(info_buf, 3); // base_type "t3"
	buf_append_cstr(info_buf, "t3");
	buf_append_u8(info_buf, 0); // end CU1
	rz_buf_write_le32_at(info_buf, cu1_start, (ut32)(rz_buf_size(info_buf) - cu1_start - 4));

	// Patch CU0 DIE's sibling to point to CU1's DIE at index 2 (> die->index and < CU0 len)
	// so the cross-CU backing-array check is exercised, and CU1 DIE's sibling to skip t2_child
	rz_buf_write_le32_at(info_buf, cross_sibling_pos, (ut32)cu1_child_off);
	rz_buf_write_le32_at(info_buf, valid_sibling_pos, (ut32)cu1_t3_off);

	RzBinDWARF *dw = RZ_NEW0(RzBinDWARF);
	mu_assert_notnull(dw, "dw alloc");
	dw->abbrev = rz_bin_dwarf_abbrev_new(
		RzBinEndianReader_new(abbrev_copy, sizeof(abbrev_raw), false, true, NULL));
	mu_assert_notnull(dw->abbrev, "abbrev parsed");
	dw->info = rz_bin_dwarf_info_from_buf(reader_from_buf(info_buf), dw);
	mu_assert_notnull(dw->info, "info parsed");
	mu_assert_eq(rz_vector_len(&dw->info->units), 2, "two compilation units");

	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis created");
	mu_assert_true(rz_analysis_use(analysis, "x86"), "use x86");
	rz_analysis_set_bits(analysis, 64);

	rz_analysis_dwarf_preprocess_info(analysis, dw);
	RzAnalysisDebugInfo *debug_info = rz_analysis_get_debug_info(analysis);
	mu_assert_notnull(debug_info, "debug_info");
	mu_assert_notnull(ht_sp_find(debug_info->base_types_by_name, "t0", NULL), "t0 parsed");
	mu_assert_notnull(ht_sp_find(debug_info->base_types_by_name, "t1", NULL), "t1 parsed");
	mu_assert_notnull(ht_sp_find(debug_info->base_types_by_name, "t2", NULL), "t2 parsed");
	mu_assert_null(ht_sp_find(debug_info->base_types_by_name, "t2_child", NULL), "t2_child skipped");
	mu_assert_false(rz_set_u_contains(debug_info->visited, cu1_child_off), "t2_child not visited");
	mu_assert_notnull(ht_sp_find(debug_info->base_types_by_name, "t3", NULL), "t3 parsed");

	rz_buf_free(info_buf);
	rz_analysis_free(analysis);
	rz_bin_dwarf_free(dw);
	mu_end;
}

static bool test_dwarf_cyclic_subroutine_type(void) {
	// .debug_abbrev:
	//   1: DW_TAG_compile_unit (children), no attrs
	//   2: DW_TAG_subroutine_type (no children), DW_AT_type (ref4)
	//   3: DW_TAG_typedef (no children), DW_AT_name (string), DW_AT_type (ref4)
	const ut8 abbrev_raw[] = {
		1, DW_TAG_compile_unit, DW_CHILDREN_yes,
		0, 0,
		2, DW_TAG_subroutine_type, DW_CHILDREN_no,
		DW_AT_type, DW_FORM_ref4,
		0, 0,
		3, DW_TAG_typedef, DW_CHILDREN_no,
		DW_AT_name, DW_FORM_string,
		DW_AT_type, DW_FORM_ref4,
		0, 0,
		0
	};
	ut8 *abbrev_copy = rz_mem_dup(abbrev_raw, sizeof(abbrev_raw));
	mu_assert_notnull(abbrev_copy, "abbrev copy");

	RzBuffer *info_buf = rz_buf_new_empty(0);
	mu_assert_notnull(info_buf, "info buf");
	buf_append_le32(info_buf, 0); // CU length placeholder
	buf_append_le16(info_buf, 4); // DWARF v4
	buf_append_le32(info_buf, 0); // abbrev offset
	buf_append_u8(info_buf, 8); // address size
	buf_append_u8(info_buf, 1); // compile_unit

	// Self-referential subroutine_type: A -> A
	ut64 self_sub_off = rz_buf_size(info_buf);
	buf_append_u8(info_buf, 2);
	buf_append_le32(info_buf, (ut32)self_sub_off);

	buf_append_u8(info_buf, 3); // typedef "self_fn" -> self_sub_off
	buf_append_cstr(info_buf, "self_fn");
	buf_append_le32(info_buf, (ut32)self_sub_off);

	// Mutual cycle: B -> C -> B
	ut64 sub_b_off = rz_buf_size(info_buf);
	buf_append_u8(info_buf, 2);
	ut64 sub_b_type_pos = rz_buf_size(info_buf);
	buf_append_le32(info_buf, 0);

	ut64 sub_c_off = rz_buf_size(info_buf);
	buf_append_u8(info_buf, 2);
	buf_append_le32(info_buf, (ut32)sub_b_off);
	rz_buf_write_le32_at(info_buf, sub_b_type_pos, (ut32)sub_c_off);

	buf_append_u8(info_buf, 3); // typedef "mutual_fn" -> sub_b_off
	buf_append_cstr(info_buf, "mutual_fn");
	buf_append_le32(info_buf, (ut32)sub_b_off);

	buf_append_u8(info_buf, 0); // end CU
	rz_buf_write_le32_at(info_buf, 0, (ut32)(rz_buf_size(info_buf) - 4));

	RzBinDWARF *dw = RZ_NEW0(RzBinDWARF);
	mu_assert_notnull(dw, "dw alloc");
	dw->abbrev = rz_bin_dwarf_abbrev_new(
		RzBinEndianReader_new(abbrev_copy, sizeof(abbrev_raw), false, true, NULL));
	mu_assert_notnull(dw->abbrev, "abbrev parsed");
	dw->info = rz_bin_dwarf_info_from_buf(reader_from_buf(info_buf), dw);
	mu_assert_notnull(dw->info, "info parsed");

	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis created");
	mu_assert_true(rz_analysis_use(analysis, "x86"), "use x86");
	rz_analysis_set_bits(analysis, 64);

	// Must terminate cleanly without stack overflow
	rz_analysis_dwarf_preprocess_info(analysis, dw);
	RzAnalysisDebugInfo *debug_info = rz_analysis_get_debug_info(analysis);
	mu_assert_notnull(debug_info, "debug_info");
	mu_assert_notnull(ht_up_find(debug_info->callable_by_offset, self_sub_off, NULL),
		"self-referential subroutine callable created");
	mu_assert_notnull(ht_up_find(debug_info->callable_by_offset, sub_b_off, NULL),
		"mutual cycle subroutine B callable created");
	mu_assert_notnull(ht_up_find(debug_info->callable_by_offset, sub_c_off, NULL),
		"mutual cycle subroutine C callable created");

	rz_buf_free(info_buf);
	rz_analysis_free(analysis);
	rz_bin_dwarf_free(dw);
	mu_end;
}

static bool test_dwarf_variable_by_offset_reallocation(void) {
	// .debug_abbrev:
	//   1: DW_TAG_compile_unit (children), no attrs
	//   2: DW_TAG_base_type (no children), DW_AT_byte_size (data1), DW_AT_name (string)
	//   3: DW_TAG_subprogram (children), DW_AT_name (string), DW_AT_low_pc (addr)
	//   4: DW_TAG_variable (no children), DW_AT_name (string), DW_AT_type (ref4)
	const ut8 abbrev_raw[] = {
		1, DW_TAG_compile_unit, DW_CHILDREN_yes,
		0, 0,
		2, DW_TAG_base_type, DW_CHILDREN_no,
		DW_AT_byte_size, DW_FORM_data1,
		DW_AT_name, DW_FORM_string,
		0, 0,
		3, DW_TAG_subprogram, DW_CHILDREN_yes,
		DW_AT_name, DW_FORM_string,
		DW_AT_low_pc, DW_FORM_addr,
		0, 0,
		4, DW_TAG_variable, DW_CHILDREN_no,
		DW_AT_name, DW_FORM_string,
		DW_AT_type, DW_FORM_ref4,
		0, 0,
		0
	};
	ut8 *abbrev_copy = rz_mem_dup(abbrev_raw, sizeof(abbrev_raw));
	mu_assert_notnull(abbrev_copy, "abbrev copy");

	RzBuffer *info_buf = rz_buf_new_empty(0);
	mu_assert_notnull(info_buf, "info buf");
	buf_append_le32(info_buf, 0); // CU length placeholder
	buf_append_le16(info_buf, 4); // DWARF v4
	buf_append_le32(info_buf, 0); // abbrev offset
	buf_append_u8(info_buf, 8); // address size
	buf_append_u8(info_buf, 1); // compile_unit

	ut64 int_off = rz_buf_size(info_buf);
	buf_append_u8(info_buf, 2); // base_type "int"
	buf_append_u8(info_buf, 4);
	buf_append_cstr(info_buf, "int");

	buf_append_u8(info_buf, 3); // subprogram "many_vars"
	buf_append_cstr(info_buf, "many_vars");
	buf_append_le64(info_buf, 0x1000);

	// Add 16 variables (> initial RzVector capacity) to force multiple reallocations
	ut64 var_offsets[16] = { 0 };
	char name_buf[16];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(var_offsets); i++) {
		var_offsets[i] = rz_buf_size(info_buf);
		buf_append_u8(info_buf, 4);
		rz_strf(name_buf, "v%" PFMTSZu, i);
		buf_append_cstr(info_buf, name_buf);
		buf_append_le32(info_buf, (ut32)int_off);
	}
	buf_append_u8(info_buf, 0); // end subprogram children
	buf_append_u8(info_buf, 0); // end CU children
	rz_buf_write_le32_at(info_buf, 0, (ut32)(rz_buf_size(info_buf) - 4));

	RzBinDWARF *dw = RZ_NEW0(RzBinDWARF);
	mu_assert_notnull(dw, "dw alloc");
	dw->abbrev = rz_bin_dwarf_abbrev_new(
		RzBinEndianReader_new(abbrev_copy, sizeof(abbrev_raw), false, true, NULL));
	mu_assert_notnull(dw->abbrev, "abbrev parsed");
	dw->info = rz_bin_dwarf_info_from_buf(reader_from_buf(info_buf), dw);
	mu_assert_notnull(dw->info, "info parsed");

	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis created");
	mu_assert_true(rz_analysis_use(analysis, "x86"), "use x86");
	rz_analysis_set_bits(analysis, 64);

	rz_analysis_dwarf_preprocess_info(analysis, dw);
	RzAnalysisDebugInfo *debug_info = rz_analysis_get_debug_info(analysis);
	mu_assert_notnull(debug_info, "debug_info");

	// Every variable_by_offset pointer must remain valid (no UAF under ASan)
	for (size_t i = 0; i < RZ_ARRAY_SIZE(var_offsets); i++) {
		RzAnalysisDwarfVariable *var = ht_up_find(
			debug_info->variable_by_offset, var_offsets[i], NULL);
		mu_assert_notnull(var, "variable_by_offset entry found");
		mu_assert_eq(var->offset, var_offsets[i], "variable offset matches");
		rz_strf(name_buf, "v%" PFMTSZu, i);
		mu_assert_streq(var->name, name_buf, "variable name matches");
	}

	rz_buf_free(info_buf);
	rz_analysis_free(analysis);
	rz_bin_dwarf_free(dw);
	mu_end;
}

static bool test_dwarf_addr_get(void) {
	ut8 d[24] = { 0 };
	rz_write_le32(d, 20); // unit_length
	rz_write_le16(d + 4, 5); // DWARF version
	d[6] = 8; // address_size
	rz_write_le64(d + 8, 0x1111111111111111ULL); // entry 0
	rz_write_le64(d + 16, 0x2222222222222222ULL); // entry 1

	RzBinDwarfAddr *a = rz_bin_dwarf_addr_new(
		RzBinEndianReader_new(d, sizeof(d), false, false, NULL));
	mu_assert_notnull(a, "addr");
	ut64 v = 0;

	mu_assert_true(rz_bin_dwarf_addr_get(a, &v, 8, 8, 0), "index 0");
	mu_assert_eq(v, 0x1111111111111111ULL, "entry 0");
	mu_assert_false(rz_bin_dwarf_addr_get(a, &v, 8, 8, 0x1000000000000000ULL), "negative seek offset");
	mu_assert_true(rz_bin_dwarf_addr_get(a, &v, 8, 8, 1), "index 1");
	mu_assert_eq(v, 0x2222222222222222ULL, "entry 1");

	mu_assert_false(rz_bin_dwarf_addr_get(a, &v, 8, 8, 2), "just past end");
	mu_assert_false(rz_bin_dwarf_addr_get(a, &v, 8, 8, 0x1fffffffffffffffULL), "wraps to header");
	mu_assert_false(rz_bin_dwarf_addr_get(a, &v, 8, 8, 0x2000000000000000ULL), "wraps to entry 0");
	mu_assert_false(rz_bin_dwarf_addr_get(a, &v, 0, 8, 0), "zero address size");
	mu_assert_false(rz_bin_dwarf_addr_get(a, &v, 8, 25, 0), "base past end");
	mu_assert_false(rz_bin_dwarf_addr_get(a, &v, 8, 20, 0), "partial entry");

	rz_bin_dwarf_addr_free(a);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_dwarf_endian_reader_overflow);
	mu_run_test(test_dwarf_endian_reader_cstring);
	mu_run_test(test_dwarf_loclists_dump_encoding);
	mu_run_test(test_dwarf_cross_cu_sibling);
	mu_run_test(test_dwarf_cyclic_subroutine_type);
	mu_run_test(test_dwarf_variable_by_offset_reallocation);
	mu_run_test(test_dwarf_addr_get);
	return tests_passed != tests_run;
}

mu_main(all_tests)
