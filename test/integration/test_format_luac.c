// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_bin.h>
#include <rz_analysis.h>
#include <rz_core.h>
#include "../unit/minunit.h"

static bool open_luajit_malformed_no_bogus_entries(RzBin *bin, const ut8 *data, size_t len, const char *name) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, len);
	mu_assert_notnull(buf, "luajit malformed buf");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = name;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	if (bf && bf->o && RZ_STR_EQ(bf->o->plugin->name, "luac")) {
		RzPVector *secs = rz_bin_object_get_sections(bf->o);
		if (secs) {
			void **it;
			rz_pvector_foreach (secs, it) {
				const RzBinSection *sec = *it;
				mu_assert_false(sec && sec->name && strstr(sec->name, ".table"),
					"malformed KGC table must not emit a .table section");
			}
			rz_pvector_free(secs);
		}
		const RzPVector *strs = rz_bin_object_get_strings(bf->o);
		if (strs) {
			mu_assert_eq(rz_pvector_len(strs), 0, "malformed KGC/table string must not emit strings");
		}
	}
	if (bf) {
		rz_bin_file_delete(bin, bf);
	}
	rz_buf_free(buf);
	return true;
}

static bool assert_luajit_rejected(RzBin *bin, const ut8 *data, size_t len, const char *name) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, len);
	mu_assert_notnull(buf, "luajit rejected buf");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = name;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	if (bf) {
		mu_assert_true(RZ_STR_NE(bf->o->plugin->name, "luac"), "malformed luajit header/proto must be rejected");
		rz_bin_file_delete(bin, bf);
	}
	rz_buf_free(buf);
	return true;
}

bool test_luajit_malformed_header_and_kgc(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt = { 0 };

	// 1) Patch real bins/luaJIT/bin/dumb_code_2.1.ljbc filename ULEB128 to UT64_MAX
	size_t lj_sz = 0;
	ut8 *lj_data = (ut8 *)rz_file_slurp("bins/luaJIT/bin/dumb_code_2.1.ljbc", &lj_sz);
	mu_assert_notnull(lj_data, "slurp dumb_code_2.1.ljbc");
	mu_assert_true(lj_sz > 16, "dumb_code_2.1.ljbc size");
	const ut8 uleb_max[10] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 };
	memcpy(lj_data + 5, uleb_max, sizeof(uleb_max));
	RzBuffer *buf = rz_buf_new_with_bytes(lj_data, lj_sz);
	free(lj_data);
	mu_assert_notnull(buf, "luajit max_name buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "luajit_max_name";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	if (bf) {
		mu_assert_true(RZ_STR_NE(bf->o->plugin->name, "luac"), "UT64_MAX filename length must be rejected");
		rz_bin_file_delete(bin, bf);
	}
	rz_buf_free(buf);

	// 2) Truncated LUAJIT_KGCINT ULEB128 (must not UAF/double-free kgc_obj)
	const ut8 trunc_kgcint[] = {
		0x1b, 'L', 'J', 0x02, 0x02, // stripped LuaJIT 2.1
		0x0a, // proto size = 10
		0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, // k_const=1
		0x02, 0x80 // LUAJIT_KGCINT + unterminated ULEB128 at EOF
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, trunc_kgcint, sizeof(trunc_kgcint), "luajit_trunc_kgcint"), "trunc_kgcint");

	// 3) Truncated LUAJIT_KGCCMPLX second split-64 ULEB128 (must not UAF write cmplx / double-free)
	const ut8 trunc_kgccmplx[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0c, // proto size = 12
		0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x04, 0x01, 0x02, 0x80 // LUAJIT_KGCCMPLX + r_lo=1, r_hi=2, truncated i_lo
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, trunc_kgccmplx, sizeof(trunc_kgccmplx), "luajit_trunc_kgccmplx"), "trunc_kgccmplx");

	// 4) Truncated LUAJIT_TINT inside LUAJIT_KGCTABLE (must not UAF array_value->size / double-free)
	const ut8 trunc_tint[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0d, // proto size = 13
		0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x00, 0x03, 0x80 // LUAJIT_KGCTABLE, narray=1, nhash=0, LUAJIT_TINT, truncated
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, trunc_tint, sizeof(trunc_tint), "luajit_trunc_tint"), "trunc_tint");

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_luajit_truncated_and_oversized_variants(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	// 1) Unstripped header with name_len > remaining bytes, plus malformed header ULEB128
	const ut8 trunc_fname[] = { 0x1b, 'L', 'J', 0x02, 0x00, 0x40, 'a', 'b' };
	mu_assert_true(assert_luajit_rejected(bin, trunc_fname, sizeof(trunc_fname), "lj_trunc_fname"), "reject trunc_fname");

	const ut8 bad_fname_uleb[] = { 0x1b, 'L', 'J', 0x02, 0x00, 0x80 };
	mu_assert_true(assert_luajit_rejected(bin, bad_fname_uleb, sizeof(bad_fname_uleb), "lj_bad_fname_uleb"), "reject bad_fname_uleb");

	// 2) KGC type > INT_MAX (0x80000000 in ULEB128) & truncated KGC string & truncated KGCINT hi
	const ut8 kgc_huge_type[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0d, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x80, 0x80, 0x80, 0x80, 0x08
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, kgc_huge_type, sizeof(kgc_huge_type), "lj_kgc_huge_type"), "kgc_huge_type");

	const ut8 kgc_trunc_str[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0a, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x40, 'a'
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, kgc_trunc_str, sizeof(kgc_trunc_str), "lj_kgc_trunc_str"), "kgc_trunc_str");

	const ut8 kgc_int_hi[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0b, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x02, 0x01, 0x80
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, kgc_int_hi, sizeof(kgc_int_hi), "lj_kgc_int_hi"), "kgc_int_hi");

	// 3) KGCTABLE bounds & truncated value types
	const ut8 tbl_big_arr[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0b, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x7f, 0x00
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_big_arr, sizeof(tbl_big_arr), "lj_tbl_big_arr"), "tbl_big_arr");

	const ut8 tbl_huge_arr[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0f, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x80, 0x80, 0x80, 0x80, 0x08, 0x00
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_huge_arr, sizeof(tbl_huge_arr), "lj_tbl_huge_arr"), "tbl_huge_arr");

	const ut8 tbl_big_hash[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0b, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x7f
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_big_hash, sizeof(tbl_big_hash), "lj_tbl_big_hash"), "tbl_big_hash");

	const ut8 tbl_huge_hash[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0f, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x80, 0x80, 0x80, 0x80, 0x08
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_huge_hash, sizeof(tbl_huge_hash), "lj_tbl_huge_hash"), "tbl_huge_hash");

	const ut8 tbl_trunc_narray[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0a, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x80
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_trunc_narray, sizeof(tbl_trunc_narray), "lj_tbl_trunc_narray"), "tbl_trunc_narray");

	const ut8 tbl_trunc_nhash[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0b, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x80
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_trunc_nhash, sizeof(tbl_trunc_nhash), "lj_tbl_trunc_nhash"), "tbl_trunc_nhash");

	const ut8 tbl_trunc_arr_uleb[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0c, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x00, 0x80
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_trunc_arr_uleb, sizeof(tbl_trunc_arr_uleb), "lj_tbl_trunc_arr_uleb"), "tbl_trunc_arr_uleb");

	const ut8 tbl_huge_valtype[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x10, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x00, 0x80, 0x80, 0x80, 0x80, 0x08
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_huge_valtype, sizeof(tbl_huge_valtype), "lj_tbl_huge_valtype"), "tbl_huge_valtype");

	const ut8 tbl_tflt_lo[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0d, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x00, 0x04, 0x80
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_tflt_lo, sizeof(tbl_tflt_lo), "lj_tbl_tflt_lo"), "tbl_tflt_lo");

	const ut8 tbl_tflt_hi[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0e, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x00, 0x04, 0x01, 0x80
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_tflt_hi, sizeof(tbl_tflt_hi), "lj_tbl_tflt_hi"), "tbl_tflt_hi");

	const ut8 tbl_tstr_trunc[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0d, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x00, 0x40, 'a'
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_tstr_trunc, sizeof(tbl_tstr_trunc), "lj_tbl_tstr_trunc"), "tbl_tstr_trunc");

	const ut8 tbl_hash_key_fail[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0d, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x01, 0x03, 0x80
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_hash_key_fail, sizeof(tbl_hash_key_fail), "lj_tbl_hash_key_fail"), "tbl_hash_key_fail");

	const ut8 tbl_hash_val_fail[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0f, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x01, 0x03, 0x01, 0x03, 0x80
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_hash_val_fail, sizeof(tbl_hash_val_fail), "lj_tbl_hash_val_fail"), "tbl_hash_val_fail");

	const ut8 tbl_hash_key_uleb[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0d, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x01, 0x80, 0x80
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_hash_key_uleb, sizeof(tbl_hash_key_uleb), "lj_tbl_hash_key_uleb"), "tbl_hash_key_uleb");

	const ut8 tbl_hash_val_uleb[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0e, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x01, 0x00, 0x80, 0x80
	};
	mu_assert_true(open_luajit_malformed_no_bogus_entries(bin, tbl_hash_val_uleb, sizeof(tbl_hash_val_uleb), "lj_tbl_hash_val_uleb"), "tbl_hash_val_uleb");

	// 4) Proto header bounds: proto_size > rem, proto_size == rem (end_len overflow),
	//    k_const / num_const / num_ins exceeding proto->size or INT_MAX, and multi-proto error cleanup
	const ut8 proto_oversize[] = { 0x1b, 'L', 'J', 0x02, 0x02, 0x7f, 0x00 };
	mu_assert_true(assert_luajit_rejected(bin, proto_oversize, sizeof(proto_oversize), "lj_proto_oversize"), "reject proto_oversize");

	const ut8 proto_exact_rem[] = { 0x1b, 'L', 'J', 0x02, 0x02, 0x02, 0x00 };
	mu_assert_true(assert_luajit_rejected(bin, proto_exact_rem, sizeof(proto_exact_rem), "lj_proto_exact_rem"), "reject proto_exact_rem");

	const ut8 proto_big_kconst[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x08, 0x00, 0x00, 0x01, 0x00, 0x7f, 0x00, 0x00, 0x00
	};
	mu_assert_true(assert_luajit_rejected(bin, proto_big_kconst, sizeof(proto_big_kconst), "lj_proto_big_kconst"), "reject proto_big_kconst");

	const ut8 proto_huge_kconst[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0c, 0x00, 0x00, 0x01, 0x00, 0x80, 0x80, 0x80, 0x80, 0x08, 0x00, 0x00, 0x00
	};
	mu_assert_true(assert_luajit_rejected(bin, proto_huge_kconst, sizeof(proto_huge_kconst), "lj_proto_huge_kconst"), "reject proto_huge_kconst");

	const ut8 proto_big_numconst[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x7f, 0x00, 0x00
	};
	mu_assert_true(assert_luajit_rejected(bin, proto_big_numconst, sizeof(proto_big_numconst), "lj_proto_big_numconst"), "reject proto_big_numconst");

	const ut8 proto_huge_numconst[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0c, 0x00, 0x00, 0x01, 0x00, 0x00, 0x80, 0x80, 0x80, 0x80, 0x08, 0x00, 0x00
	};
	mu_assert_true(assert_luajit_rejected(bin, proto_huge_numconst, sizeof(proto_huge_numconst), "lj_proto_huge_numconst"), "reject proto_huge_numconst");

	const ut8 proto_big_ins[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00
	};
	mu_assert_true(assert_luajit_rejected(bin, proto_big_ins, sizeof(proto_big_ins), "lj_proto_big_ins"), "reject proto_big_ins");

	const ut8 proto_huge_ins[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0c, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x80, 0x80, 0x80, 0x80, 0x08, 0x00
	};
	mu_assert_true(assert_luajit_rejected(bin, proto_huge_ins, sizeof(proto_huge_ins), "lj_proto_huge_ins"), "reject proto_huge_ins");

	// Valid first proto followed by malformed second proto (exercises proto_list cleanup)
	const ut8 proto_second_fail[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x7f, 0x00
	};
	mu_assert_true(assert_luajit_rejected(bin, proto_second_fail, sizeof(proto_second_fail), "lj_proto_second_fail"), "reject proto_second_fail");

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_luac_long_const_analysis_no_overflow(void) {
	// 1) Lua 5.2: load unpatched bins/luac/test_long_string52.luac (native tag 0x04 LUA_TSTRING)
	// so the 282-byte string constant exercises get_const_string_b() truncation to LUA_CONST_BUF_SIZE.
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	rz_type_db_format_set(typedb, "LuaConstant", "bX type value");
	rz_type_db_format_set(typedb, "LuaUpvalue", "bbbz instack idx kind nam");
	rz_type_db_format_set(typedb, "LuaLocalVar", "ziIIq name len start end off");

	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	RzBinFile *bf52 = rz_bin_open(core->bin, "bins/luac/test_long_string52.luac", &opt);
	mu_assert_notnull(bf52, "open test_long_string52.luac");
	mu_assert_streq(bf52->o->plugin->name, "luac", "luac plugin");

	mu_assert_true(rz_analysis_use(core->analysis, "luac"), "analysis use luac");
	rz_analysis_set_cpu(core->analysis, "5.2");
	mu_assert_true(rz_analysis_set_bits(core->analysis, 32), "analysis bits 32");

	// Lua 5.2 OP_LOADK r0, K[0] (opcode 1, A=0, Bx=0)
	const ut8 loadk52[4] = { 0x01, 0x00, 0x00, 0x00 };
	RzAnalysisOp op = { 0 };
	int len = rz_analysis_op(core->analysis, &op, 0x0, loadk52, sizeof(loadk52), RZ_ANALYSIS_OP_MASK_ALL);
	mu_assert_eq(len, 4, "lua 5.2 OP_LOADK analyzed safely");
	const char *cmt52 = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x0);
	mu_assert_notnull(cmt52, "lua 5.2 long string comment written");
	mu_assert_true(rz_str_startswith(cmt52, "r0 = "), "lua 5.2 long string comment prefix");
	mu_assert_true(strlen(cmt52) < 140, "lua 5.2 long string truncated to LUA_CONST_BUF_SIZE");
	rz_analysis_op_fini(&op);

	rz_bin_file_delete(core->bin, bf52);

	// 2) Lua 5.3 minimal bytecode with a 1e308 float constant (316 chars formatted by %f)
	const ut8 lua53_flt[] = {
		0x1b, 'L', 'u', 'a', 0x53, 0x00,
		0x19, 0x93, 0x0d, 0x0a, 0x1a, 0x0a,
		0x04, 0x08, 0x04, 0x08, 0x08,
		0x78, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // LUAC_INT_VALIDATION
		0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x77, 0x40, // 370.5
		0x01, // sizeupvalues
		0x00, // source name (empty)
		0x00, 0x00, 0x00, 0x00, // linedefined
		0x00, 0x00, 0x00, 0x00, // lastlinedefined
		0x00, 0x01, 0x02, // numparams, is_vararg, maxstacksize
		0x01, 0x00, 0x00, 0x00, // code count = 1
		0x01, 0x00, 0x00, 0x00, // OP_LOADK r0, K[0]
		0x05, 0x00, 0x00, 0x00, // const count = 5
		0x03, 0xa0, 0xc8, 0xeb, 0x85, 0xf3, 0xcc, 0xe1, 0x7f, // K[0]: float 1e308
		0x13, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // K[1]: int 42
		0x01, 0x01, // K[2]: bool true
		0x01, 0x00, // K[3]: bool false
		0x00, // K[4]: nil
		0x00, 0x00, 0x00, 0x00, // upvalues count = 0
		0x00, 0x00, 0x00, 0x00, // protos count = 0
		0x00, 0x00, 0x00, 0x00, // lineinfo count = 0
		0x00, 0x00, 0x00, 0x00, // locvars count = 0
		0x00, 0x00, 0x00, 0x00 // upval names count = 0
	};
	RzBuffer *buf53 = rz_buf_new_with_bytes(lua53_flt, sizeof(lua53_flt));
	mu_assert_notnull(buf53, "lua53 buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "float_1e308_53.luac";
	RzBinFile *bf53 = rz_bin_open_buf(core->bin, buf53, &opt);
	mu_assert_notnull(bf53, "open lua53 float");
	mu_assert_streq(bf53->o->plugin->name, "luac", "luac plugin for 5.3");

	rz_analysis_set_cpu(core->analysis, "5.3");
	// Analyze OP_LOADK r0, K[Bx] for Bx = 0 (float), 1 (int), 2 (true), 3 (false), 4 (nil),
	// 99 (out-of-range), and 0x20000 (MSB >= 0x80 to verify lua_build_instruction shift safety)
	const ut32 bx_vals[] = { 0, 1, 2, 3, 4, 99, 0x20000 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bx_vals); i++) {
		ut8 loadk53[4];
		rz_write_le32(loadk53, 1u | (bx_vals[i] << 14));
		rz_analysis_op_init(&op);
		len = rz_analysis_op(core->analysis, &op, 0x0, loadk53, sizeof(loadk53), RZ_ANALYSIS_OP_MASK_ALL);
		mu_assert_eq(len, 4, "lua 5.3 OP_LOADK analyzed safely");
		const char *cmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x0);
		if (bx_vals[i] == 0) {
			mu_assert_notnull(cmt, "float 1e308 comment written");
			mu_assert_true(rz_str_startswith(cmt, "r0 = 100000"), "float 1e308 formatted");
			mu_assert_true(strlen(cmt) < 140, "float 1e308 truncated to LUA_CONST_BUF_SIZE");
		} else if (bx_vals[i] == 1) {
			mu_assert_streq(cmt, "r0 = 42", "int 42 formatted");
		} else if (bx_vals[i] == 2) {
			mu_assert_streq(cmt, "r0 = true", "bool true formatted");
		} else if (bx_vals[i] == 3) {
			mu_assert_streq(cmt, "r0 = false", "bool false formatted");
		}
		rz_analysis_op_fini(&op);
	}

	rz_bin_file_delete(core->bin, bf53);
	rz_buf_free(buf53);
	rz_core_free(core);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_luajit_malformed_header_and_kgc);
	mu_run_test(test_luajit_truncated_and_oversized_variants);
	mu_run_test(test_luac_long_const_analysis_no_overflow);
	return tests_passed != tests_run;
}

mu_main(all_tests)
