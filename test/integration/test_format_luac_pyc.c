// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_bin.h>
#include <rz_analysis.h>
#include <rz_asm.h>
#include <rz_core.h>
#include "../unit/minunit.h"

bool test_luajit_malformed_header_and_kgc(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt = { 0 };

	// 1) LuaJIT 2.1 unstripped header with name_len = UT64_MAX (ULEB128)
	const ut8 max_name_hdr[] = {
		0x1b, 'L', 'J', 0x02, 0x00,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
		0x00
	};
	RzBuffer *buf = rz_buf_new_with_bytes(max_name_hdr, sizeof(max_name_hdr));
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
	buf = rz_buf_new_with_bytes(trunc_kgcint, sizeof(trunc_kgcint));
	mu_assert_notnull(buf, "luajit trunc_kgcint buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "luajit_trunc_kgcint";
	bf = rz_bin_open_buf(bin, buf, &opt);
	if (bf) {
		rz_bin_file_delete(bin, bf);
	}
	rz_buf_free(buf);

	// 3) Truncated LUAJIT_KGCCMPLX second split-64 ULEB128 (must not UAF write cmplx / double-free)
	const ut8 trunc_kgccmplx[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0c, // proto size = 12
		0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x04, 0x01, 0x02, 0x80 // LUAJIT_KGCCMPLX + r_lo=1, r_hi=2, truncated i_lo
	};
	buf = rz_buf_new_with_bytes(trunc_kgccmplx, sizeof(trunc_kgccmplx));
	mu_assert_notnull(buf, "luajit trunc_kgccmplx buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "luajit_trunc_kgccmplx";
	bf = rz_bin_open_buf(bin, buf, &opt);
	if (bf) {
		rz_bin_file_delete(bin, bf);
	}
	rz_buf_free(buf);

	// 4) Truncated LUAJIT_TINT inside LUAJIT_KGCTABLE (must not UAF array_value->size / double-free)
	const ut8 trunc_tint[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0d, // proto size = 13
		0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x00, 0x03, 0x80 // LUAJIT_KGCTABLE, narray=1, nhash=0, LUAJIT_TINT, truncated
	};
	buf = rz_buf_new_with_bytes(trunc_tint, sizeof(trunc_tint));
	mu_assert_notnull(buf, "luajit trunc_tint buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "luajit_trunc_tint";
	bf = rz_bin_open_buf(bin, buf, &opt);
	if (bf) {
		rz_bin_file_delete(bin, bf);
	}
	rz_buf_free(buf);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static void open_luajit_buf(RzBin *bin, const ut8 *data, size_t len, const char *name) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, len);
	if (!buf) {
		return;
	}
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = name;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	if (bf) {
		rz_bin_file_delete(bin, bf);
	}
	rz_buf_free(buf);
}

bool test_luajit_valid_and_truncated_variants(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	// 1) Unstripped LuaJIT 2.1 with valid filename ("t.lua") + child proto + parent proto
	//    exercising KGCCHILD, KGCTABLE (array: NIL/INT/FLT/STR + hash: STR->INT), KGCINT, KGCCMPLX, KGCSTR
	const ut8 valid_lj[] = {
		0x1b, 'L', 'J', 0x02, 0x00, // unstripped LuaJIT 2.1
		0x05, 't', '.', 'l', 'u', 'a', // filename len=5 "t.lua"
		// Child proto: size=8 (flags, numparams, framesize, numuv, k_const=0, num_const=0, num_ins=0, dbg_len=0)
		0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
		// Parent proto: size=38 (0x26)
		0x26,
		0x00, 0x00, 0x02, 0x00, // flags, numparams, framesize, numuv=0
		0x05, // k_const = 5
		0x00, // num_const = 0
		0x00, // num_ins = 0
		0x00, // dbg_len = 0
		// kgc[0]: LUAJIT_KGCCHILD (0)
		0x00,
		// kgc[1]: LUAJIT_KGCTABLE (1), narray=4, nhash=1
		0x01, 0x04, 0x01,
		0x00, // array[0]: LUAJIT_TNILL
		0x03, 0x07, // array[1]: LUAJIT_TINT = 7
		0x04, 0x01, 0x02, // array[2]: LUAJIT_TFLT lo=1, hi=2
		0x07, 'h', 'i', // array[3]: LUAJIT_TSTR + 2 = "hi"
		0x06, 'k', 0x03, 0x09, // hash[0]: key="k", val=INT(9)
		// kgc[2]: LUAJIT_KGCINT (2) lo=1, hi=0
		0x02, 0x01, 0x00,
		// kgc[3]: LUAJIT_KGCCMPLX (4) r_lo=1, r_hi=0, i_lo=2, i_hi=0
		0x04, 0x01, 0x00, 0x02, 0x00,
		// kgc[4]: LUAJIT_KGCSTR + 3 (8) "abc"
		0x08, 'a', 'b', 'c',
		0x00 // terminator
	};
	RzBuffer *vbuf = rz_buf_new_with_bytes(valid_lj, sizeof(valid_lj));
	mu_assert_notnull(vbuf, "valid_lj buf");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "valid_luajit.lj";
	RzBinFile *vbf = rz_bin_open_buf(bin, vbuf, &opt);
	mu_assert_notnull(vbf, "open valid_lj");
	mu_assert_streq(vbf->o->plugin->name, "luac", "valid_lj plugin");
	rz_bin_file_delete(bin, vbf);
	rz_buf_free(vbuf);

	// 2) Unstripped header with name_len > remaining bytes
	const ut8 trunc_fname[] = { 0x1b, 'L', 'J', 0x02, 0x00, 0x40, 'a', 'b' };
	open_luajit_buf(bin, trunc_fname, sizeof(trunc_fname), "lj_trunc_fname");

	// 3) KGC type > INT_MAX (0x80000000 in ULEB128)
	const ut8 kgc_huge_type[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0d, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x80, 0x80, 0x80, 0x80, 0x08
	};
	open_luajit_buf(bin, kgc_huge_type, sizeof(kgc_huge_type), "lj_kgc_huge_type");

	// 4) KGC string truncated (len > buf_size - offset)
	const ut8 kgc_trunc_str[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0a, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x40, 'a'
	};
	open_luajit_buf(bin, kgc_trunc_str, sizeof(kgc_trunc_str), "lj_kgc_trunc_str");

	// 5) KGCINT with truncated hi ULEB128
	const ut8 kgc_int_hi[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0b, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x02, 0x01, 0x80
	};
	open_luajit_buf(bin, kgc_int_hi, sizeof(kgc_int_hi), "lj_kgc_int_hi");

	// 6) KGCTABLE: narray > buf_size, nhash > buf_size / 2, truncated narray/nhash,
	//    truncated TFLT lo/hi, truncated TSTR, type > INT_MAX, truncated hash_key & hash_val
	const ut8 tbl_big_arr[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0b, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x7f, 0x00
	};
	open_luajit_buf(bin, tbl_big_arr, sizeof(tbl_big_arr), "lj_tbl_big_arr");

	const ut8 tbl_big_hash[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0b, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x7f
	};
	open_luajit_buf(bin, tbl_big_hash, sizeof(tbl_big_hash), "lj_tbl_big_hash");

	const ut8 tbl_trunc_narray[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0a, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x80
	};
	open_luajit_buf(bin, tbl_trunc_narray, sizeof(tbl_trunc_narray), "lj_tbl_trunc_narray");

	const ut8 tbl_trunc_nhash[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0b, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x80
	};
	open_luajit_buf(bin, tbl_trunc_nhash, sizeof(tbl_trunc_nhash), "lj_tbl_trunc_nhash");

	const ut8 tbl_huge_valtype[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x10, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x00, 0x80, 0x80, 0x80, 0x80, 0x08
	};
	open_luajit_buf(bin, tbl_huge_valtype, sizeof(tbl_huge_valtype), "lj_tbl_huge_valtype");

	const ut8 tbl_tflt_lo[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0d, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x00, 0x04, 0x80
	};
	open_luajit_buf(bin, tbl_tflt_lo, sizeof(tbl_tflt_lo), "lj_tbl_tflt_lo");

	const ut8 tbl_tflt_hi[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0e, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x00, 0x04, 0x01, 0x80
	};
	open_luajit_buf(bin, tbl_tflt_hi, sizeof(tbl_tflt_hi), "lj_tbl_tflt_hi");

	const ut8 tbl_tstr_trunc[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0d, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x00, 0x40, 'a'
	};
	open_luajit_buf(bin, tbl_tstr_trunc, sizeof(tbl_tstr_trunc), "lj_tbl_tstr_trunc");

	const ut8 tbl_hash_key_fail[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0d, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x01, 0x03, 0x80
	};
	open_luajit_buf(bin, tbl_hash_key_fail, sizeof(tbl_hash_key_fail), "lj_tbl_hash_key_fail");

	const ut8 tbl_hash_val_fail[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0f, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x01, 0x03, 0x01, 0x03, 0x80
	};
	open_luajit_buf(bin, tbl_hash_val_fail, sizeof(tbl_hash_val_fail), "lj_tbl_hash_val_fail");

	const ut8 tbl_hash_key_uleb[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0d, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x01, 0x80, 0x80
	};
	open_luajit_buf(bin, tbl_hash_key_uleb, sizeof(tbl_hash_key_uleb), "lj_tbl_hash_key_uleb");

	const ut8 tbl_hash_val_uleb[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x0e, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x01, 0x00, 0x80, 0x80
	};
	open_luajit_buf(bin, tbl_hash_val_uleb, sizeof(tbl_hash_val_uleb), "lj_tbl_hash_val_uleb");

	// 7) Proto header bounds: proto_size > rem, k_const > proto->size, num_const > proto->size, num_ins > proto->size / 4
	const ut8 proto_oversize[] = { 0x1b, 'L', 'J', 0x02, 0x02, 0x7f, 0x00 };
	open_luajit_buf(bin, proto_oversize, sizeof(proto_oversize), "lj_proto_oversize");

	const ut8 proto_big_kconst[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x08, 0x00, 0x00, 0x01, 0x00, 0x7f, 0x00, 0x00, 0x00
	};
	open_luajit_buf(bin, proto_big_kconst, sizeof(proto_big_kconst), "lj_proto_big_kconst");

	const ut8 proto_big_numconst[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x7f, 0x00, 0x00
	};
	open_luajit_buf(bin, proto_big_numconst, sizeof(proto_big_numconst), "lj_proto_big_numconst");

	const ut8 proto_big_ins[] = {
		0x1b, 'L', 'J', 0x02, 0x02,
		0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00
	};
	open_luajit_buf(bin, proto_big_ins, sizeof(proto_big_ins), "lj_proto_big_ins");

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_luac_long_const_analysis_no_overflow(void) {
	// 1) Lua 5.4: patch real bins/luac/test_long_string54.luac tag 0x14 -> 0x04 (LUA_TSTRING)
	// so the 282-byte string constant exercises get_const_string_b() LUA_TSTRING formatting.
	size_t sz54 = 0;
	ut8 *data54 = (ut8 *)rz_file_slurp("bins/luac/test_long_string54.luac", &sz54);
	mu_assert_notnull(data54, "slurp test_long_string54.luac");
	mu_assert_true(sz54 > 0x60 && data54[0x5d] == 0x14, "expected LUA_VLNGSTR tag at 0x5d");
	data54[0x5d] = 0x04; // LUA_TSTRING / LUA_VSHRSTR

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	rz_type_db_format_set(typedb, "LuaConstant", "bX type value");
	rz_type_db_format_set(typedb, "LuaUpvalue", "bbbz instack idx kind nam");
	rz_type_db_format_set(typedb, "LuaLocalVar", "ziIIq name len start end off");

	RzBuffer *buf54 = rz_buf_new_with_bytes(data54, sz54);
	free(data54);
	mu_assert_notnull(buf54, "lua54 buf");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "long_string54.luac";
	RzBinFile *bf54 = rz_bin_open_buf(core->bin, buf54, &opt);
	mu_assert_notnull(bf54, "open patched lua54");
	mu_assert_streq(bf54->o->plugin->name, "luac", "luac plugin");

	mu_assert_true(rz_analysis_use(core->analysis, "luac"), "analysis use luac");
	rz_analysis_set_cpu(core->analysis, "5.4");
	mu_assert_true(rz_analysis_set_bits(core->analysis, 32), "analysis bits 32");

	// Lua 5.4 OP_LOADK r0, K[0] (opcode 3, A=0, Bx=0)
	const ut8 loadk54[4] = { 0x03, 0x00, 0x00, 0x00 };
	RzAnalysisOp op = { 0 };
	int len = rz_analysis_op(core->analysis, &op, 0x0, loadk54, sizeof(loadk54), RZ_ANALYSIS_OP_MASK_ALL);
	mu_assert_eq(len, 4, "lua 5.4 OP_LOADK analyzed safely");
	rz_analysis_op_fini(&op);

	rz_bin_file_delete(core->bin, bf54);
	rz_buf_free(buf54);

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
	// Analyze OP_LOADK r0, K[Bx] for Bx = 0 (float), 1 (int), 2 (true), 3 (false), 4 (nil), 99 (out-of-range)
	const ut32 bx_vals[] = { 0, 1, 2, 3, 4, 99 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bx_vals); i++) {
		ut8 loadk53[4];
		rz_write_le32(loadk53, 1u | (bx_vals[i] << 14));
		rz_analysis_op_init(&op);
		len = rz_analysis_op(core->analysis, &op, 0x0, loadk53, sizeof(loadk53), RZ_ANALYSIS_OP_MASK_ALL);
		mu_assert_eq(len, 4, "lua 5.3 OP_LOADK analyzed safely");
		rz_analysis_op_fini(&op);
	}

	rz_bin_file_delete(core->bin, bf53);
	rz_buf_free(buf53);
	rz_core_free(core);
	mu_end;
}

bool test_pyc_disasm_and_marshal_safety(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzBin *bin = core->bin;
	RzAsm *a = core->rasm;

	// 1) Python 3.6 .pyc testing:
	//    - LOAD_CONST 0 (empty tuple () -> no buf[-1] heap underflow)
	//    - LOAD_CONST 1 (nested tuple ((), "ok") -> no type confusion)
	//    - MAKE_FUNCTION 0x0f (all flags -> no UAF/double-free)
	//    - COMPARE_OP 0xff (out-of-range -> no cmp_op OOB read)
	//    - truncated 1-byte buffer (no code[1] OOB read)
	const ut8 pyc36[] = {
		0x33, 0x0d, 0x0d, 0x0a, // Python 3.6.0 magic
		0x00, 0x00, 0x00, 0x00, // mtime
		0x00, 0x00, 0x00, 0x00, // size
		'c', // TYPE_CODE_v1 at 0x0c
		0x00, 0x00, 0x00, 0x00, // argcount
		0x00, 0x00, 0x00, 0x00, // kwonlyargcount
		0x00, 0x00, 0x00, 0x00, // nlocals
		0x04, 0x00, 0x00, 0x00, // stacksize
		0x00, 0x00, 0x00, 0x00, // flags
		's', 0x08, 0x00, 0x00, 0x00, // code (8 bytes)
		0x64, 0x00, // LOAD_CONST 0 (empty tuple)
		0x64, 0x01, // LOAD_CONST 1 (nested tuple)
		0x84, 0x0f, // MAKE_FUNCTION 0x0f (all 4 flags)
		0x6b, 0xff, // COMPARE_OP 0xff (out-of-range)
		')', 0x02, // consts: 2 elements
		')', 0x00, //   [0]: empty tuple ()
		')', 0x02, ')', 0x00, 'z', 0x02, 'o', 'k', //   [1]: ((), "ok")
		')', 0x00, // names
		')', 0x00, // varnames
		')', 0x00, // freevars
		')', 0x00, // cellvars
		'z', 0x07, 't', 'e', 's', 't', '.', 'p', 'y', // filename
		'z', 0x08, '<', 'm', 'o', 'd', 'u', 'l', 'e', '>', // name
		0x01, 0x00, 0x00, 0x00, // firstlineno
		's', 0x00, 0x00, 0x00, 0x00 // lnotab
	};
	RzBuffer *buf36 = rz_buf_new_with_bytes(pyc36, sizeof(pyc36));
	mu_assert_notnull(buf36, "pyc36 buf");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "test36.pyc";
	RzBinFile *bf36 = rz_bin_open_buf(bin, buf36, &opt);
	mu_assert_notnull(bf36, "open pyc36");
	mu_assert_streq(bf36->o->plugin->name, "pyc", "pyc plugin");

	const RzPVector /*<RzBinAddr *>*/ *entries = rz_bin_object_get_entries(bf36->o);
	mu_assert_notnull(entries, "pyc36 entries");
	mu_assert_eq(rz_pvector_len(entries), 1, "one entry");
	RzBinAddr *entry = rz_pvector_at(entries, 0);
	ut64 pc = entry->vaddr;

	mu_assert_true(rz_asm_use(a, "pyc"), "asm use pyc");
	rz_asm_set_pc_align(a, 1);
	rz_asm_set_cpu(a, bf36->o->info->cpu);
	mu_assert_true(rz_asm_set_bits(a, bf36->o->info->bits), "asm bits");

	const ut8 code_bytes[] = { 0x64, 0x00, 0x64, 0x01, 0x84, 0x0f, 0x6b, 0xff };
	RzAsmOp aop = { 0 };

	rz_asm_set_pc(a, pc);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code_bytes, 2), 2, "LOAD_CONST empty tuple");
	mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "()", "empty tuple formatted");
	rz_asm_op_fini(&aop);

	rz_asm_set_pc(a, pc + 2);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code_bytes + 2, 2), 2, "LOAD_CONST nested tuple");
	mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "((),ok)", "nested tuple formatted safely");
	rz_asm_op_fini(&aop);

	rz_asm_set_pc(a, pc + 4);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code_bytes + 4, 2), 2, "MAKE_FUNCTION 0x0f");
	mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "default, keyword-only, annotation, closure", "MAKE_FUNCTION flags");
	rz_asm_op_fini(&aop);

	rz_asm_set_pc(a, pc + 6);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code_bytes + 6, 2), 2, "COMPARE_OP out-of-range");
	mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "255", "out-of-range compare op formatted safely");
	rz_asm_op_fini(&aop);

	// Truncated 1-byte buffer must not read code[1] out of bounds
	rz_asm_set_pc(a, pc);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code_bytes, 1), 0, "truncated 1-byte instruction rejected");
	rz_asm_op_fini(&aop);

	rz_bin_file_delete(bin, bf36);
	rz_buf_free(buf36);

	// 2) Python 3.11 crafted marshal: non-tuple localsplusnames (TYPE_INT)
	const ut8 pyc311_bad_type[] = {
		0xa7, 0x0d, 0x0d, 0x0a, // Python 3.11 magic (3495)
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		'c', // TYPE_CODE_v1 at 0x10
		0x00, 0x00, 0x00, 0x00, // argcount
		0x00, 0x00, 0x00, 0x00, // posonlyargcount
		0x00, 0x00, 0x00, 0x00, // kwonlyargcount
		0x01, 0x00, 0x00, 0x00, // stacksize
		0x00, 0x00, 0x00, 0x00, // flags
		's', 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, // code
		')', 0x00, // consts
		')', 0x00, // names
		'i', 0x01, 0x00, 0x00, 0x00, // localsplusnames: TYPE_INT (invalid!)
		's', 0x01, 0x00, 0x00, 0x00, 0x20, // localspluskinds
		'z', 0x01, 'f', // filename
		'z', 0x01, 'm', // name
		'z', 0x01, 'm', // qualname
		0x01, 0x00, 0x00, 0x00, // firstlineno
		's', 0x00, 0x00, 0x00, 0x00, // lnotab
		's', 0x00, 0x00, 0x00, 0x00 // exceptiontable
	};
	RzBuffer *buf311a = rz_buf_new_with_bytes(pyc311_bad_type, sizeof(pyc311_bad_type));
	mu_assert_notnull(buf311a, "pyc311 bad type buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyc311_bad_type.pyc";
	RzBinFile *bf311a = rz_bin_open_buf(bin, buf311a, &opt);
	mu_assert_notnull(bf311a, "open pyc311 bad type");
	RzPVector /*<RzBinSection *>*/ *secs_a = rz_bin_object_get_sections(bf311a->o);
	mu_assert_eq(rz_pvector_len(secs_a), 0, "invalid localsplusnames yields no code sections");
	rz_pvector_free(secs_a);
	rz_bin_file_delete(bin, bf311a);
	rz_buf_free(buf311a);

	// 3) Python 3.11 crafted marshal: localspluskinds shorter than localsplusnames (3 names, 1 byte)
	const ut8 pyc311_short_kinds[] = {
		0xa7, 0x0d, 0x0d, 0x0a,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		'c',
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		's', 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		')', 0x00,
		')', 0x00,
		')', 0x03, 'z', 0x01, 'a', 'z', 0x01, 'b', 'z', 0x01, 'c', // 3 names
		's', 0x01, 0x00, 0x00, 0x00, 0x20, // only 1 byte of kinds!
		'z', 0x01, 'f',
		'z', 0x01, 'm',
		'z', 0x01, 'm',
		0x01, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00
	};
	RzBuffer *buf311b = rz_buf_new_with_bytes(pyc311_short_kinds, sizeof(pyc311_short_kinds));
	mu_assert_notnull(buf311b, "pyc311 short kinds buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyc311_short_kinds.pyc";
	RzBinFile *bf311b = rz_bin_open_buf(bin, buf311b, &opt);
	mu_assert_notnull(bf311b, "open pyc311 short kinds");
	RzPVector /*<RzBinSection *>*/ *secs_b = rz_bin_object_get_sections(bf311b->o);
	mu_assert_eq(rz_pvector_len(secs_b), 0, "truncated localspluskinds yields no code sections");
	rz_pvector_free(secs_b);
	rz_bin_file_delete(bin, bf311b);
	rz_buf_free(buf311b);

	rz_core_free(core);
	mu_end;
}

bool test_pyc_extended_disasm_and_marshal(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzBin *bin = core->bin;
	RzAsm *a = core->rasm;
	RzBinOptions opt = { 0 };

	// 1) Python 3.6 .pyc covering:
	//    - consts[0]: TYPE_STRING with FLAG_REF (0x80 | 's') -> stored in refs[0]
	//    - consts[1]: TYPE_REF (index 0) -> copy_object(TYPE_STRING) + pyc_obj_to_string(TYPE_REF)
	//    - consts[2]: TYPE_INTERNED ('t') -> free_object(TYPE_INTERNED) + pyc_obj_to_string(TYPE_INTERNED)
	//    - consts[3]: TYPE_STRINGREF ('R', index 0) -> free_object(TYPE_STRINGREF)
	//    - consts[4]: nested TYPE_CODE_v1 ('c') with valid name/filename
	//    - consts[5]: nested TYPE_CODE_v1 ('c') with non-string name/filename (TYPE_ELLIPSIS '.')
	//    - consts[6]: 34-level deeply nested tuple -> hits PYC_MAX_FORMAT_DEPTH ("(...)")
	//    - consts[7]: tuple containing TYPE_ELLIPSIS (non-string data -> skipped cleanly)
	//    - names: ("nm", TYPE_ELLIPSIS)
	//    - varnames: ("lv", TYPE_ELLIPSIS)
	//    - freevars: (TYPE_ELLIPSIS,), cellvars: ("cv",)
	const ut8 pyc36_ext[] = {
		0x33, 0x0d, 0x0d, 0x0a, // Python 3.6.0 magic
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		'c', // root TYPE_CODE_v1
		0x00, 0x00, 0x00, 0x00, // argcount
		0x00, 0x00, 0x00, 0x00, // kwonlyargcount
		0x02, 0x00, 0x00, 0x00, // nlocals
		0x04, 0x00, 0x00, 0x00, // stacksize
		0x00, 0x00, 0x00, 0x00, // flags
		's', 0x1e, 0x00, 0x00, 0x00, // code (30 bytes = 15 insns)
		0x64, 0x00, // LOAD_CONST 0 (TYPE_STRING)
		0x64, 0x01, // LOAD_CONST 1 (TYPE_REF -> TYPE_STRING)
		0x64, 0x02, // LOAD_CONST 2 (TYPE_INTERNED)
		0x64, 0x03, // LOAD_CONST 3 (TYPE_STRINGREF)
		0x64, 0x04, // LOAD_CONST 4 (CODE valid)
		0x64, 0x05, // LOAD_CONST 5 (CODE non-string name/file)
		0x64, 0x06, // LOAD_CONST 6 (deep tuple > 32)
		0x64, 0x07, // LOAD_CONST 7 (tuple with TYPE_ELLIPSIS)
		0x65, 0x00, // LOAD_NAME 0 ("nm")
		0x65, 0x01, // LOAD_NAME 1 (TYPE_ELLIPSIS -> non-string)
		0x7c, 0x00, // LOAD_FAST 0 ("lv")
		0x7c, 0x01, // LOAD_FAST 1 (TYPE_ELLIPSIS -> non-string)
		0x88, 0x00, // LOAD_DEREF 0 (cellvar "cv")
		0x88, 0x01, // LOAD_DEREF 1 (freevar TYPE_ELLIPSIS)
		0x6b, 0x00, // COMPARE_OP 0 ("<")
		')', 0x08, // consts: 8 elements
		// [0]: FLAG_REF | 's' "s0"
		(ut8)('s' | 0x80), 0x02, 0x00, 0x00, 0x00, 's', '0',
		// [1]: 'r' ref index 0
		'r', 0x00, 0x00, 0x00, 0x00,
		// [2]: 't' TYPE_INTERNED "in"
		't', 0x02, 0x00, 0x00, 0x00, 'i', 'n',
		// [3]: 'R' TYPE_STRINGREF index 0
		'R', 0x00, 0x00, 0x00, 0x00,
		// [4]: nested TYPE_CODE_v1 valid name/filename
		'c',
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		's', 0x02, 0x00, 0x00, 0x00, 0x09, 0x00,
		')', 0x00, ')', 0x00, ')', 0x00, ')', 0x00, ')', 0x00,
		'z', 0x03, 'f', '.', 'p',
		'z', 0x02, 'f', 'n',
		0x01, 0x00, 0x00, 0x00, 's', 0x00, 0x00, 0x00, 0x00,
		// [5]: nested TYPE_CODE_v1 with TYPE_ELLIPSIS ('.') filename and name
		'c',
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		's', 0x02, 0x00, 0x00, 0x00, 0x09, 0x00,
		')', 0x00, ')', 0x00, ')', 0x00, ')', 0x00, ')', 0x00,
		'.', '.',
		0x01, 0x00, 0x00, 0x00, 's', 0x00, 0x00, 0x00, 0x00,
		// [6]: 34-level nested small tuple
		')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1,
		')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1,
		')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1,
		')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1, ')', 1,
		')', 1, ')', 1, ')', 0,
		// [7]: tuple containing TYPE_ELLIPSIS
		')', 0x01, '.',
		// names: ("nm", TYPE_ELLIPSIS)
		')', 0x02, 'z', 0x02, 'n', 'm', '.',
		// varnames: ("lv", TYPE_ELLIPSIS)
		')', 0x02, 'z', 0x02, 'l', 'v', '.',
		// freevars: (TYPE_ELLIPSIS,)
		')', 0x01, '.',
		// cellvars: ("cv",)
		')', 0x01, 'z', 0x02, 'c', 'v',
		// filename, name, firstlineno, lnotab
		'z', 0x04, 'a', '.', 'p', 'y',
		'z', 0x03, 'm', 'o', 'd',
		0x01, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00
	};
	RzBuffer *buf_ext = rz_buf_new_with_bytes(pyc36_ext, sizeof(pyc36_ext));
	mu_assert_notnull(buf_ext, "pyc36_ext buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyc36_ext.pyc";
	RzBinFile *bf_ext = rz_bin_open_buf(bin, buf_ext, &opt);
	mu_assert_notnull(bf_ext, "open pyc36_ext");
	const RzPVector /*<RzBinAddr *>*/ *entries = rz_bin_object_get_entries(bf_ext->o);
	mu_assert_notnull(entries, "pyc36_ext entries");
	RzBinAddr *entry = rz_pvector_at(entries, 0);
	ut64 pc = entry->vaddr;

	mu_assert_true(rz_asm_use(a, "pyc"), "asm use pyc");
	rz_asm_set_pc_align(a, 1);
	rz_asm_set_cpu(a, bf_ext->o->info->cpu);
	mu_assert_true(rz_asm_set_bits(a, bf_ext->o->info->bits), "asm bits");

	const ut8 code_ext[] = {
		0x64, 0x00, 0x64, 0x01, 0x64, 0x02, 0x64, 0x03,
		0x64, 0x04, 0x64, 0x05, 0x64, 0x06, 0x64, 0x07,
		0x65, 0x00, 0x65, 0x01, 0x7c, 0x00, 0x7c, 0x01,
		0x88, 0x00, 0x88, 0x01, 0x6b, 0x00
	};
	RzAsmOp aop = { 0 };
	// Zero-length buffer must return 0 safely
	rz_asm_set_pc(a, pc);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code_ext, 0), 0, "0-byte buffer rejected");
	rz_asm_op_fini(&aop);

	for (size_t off = 0; off < sizeof(code_ext); off += 2) {
		rz_asm_set_pc(a, pc + off);
		mu_assert_eq(rz_asm_disassemble(a, &aop, code_ext + off, 2), 2, "pyc36_ext insn disasm");
		if (off == 8) {
			mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "CodeObject(fn) from f.p", "code obj formatted");
		} else if (off == 12) {
			mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "(...)", "deep tuple capped");
		} else if (off == 28) {
			mu_assert_strcontains(rz_strbuf_get(&aop.buf_asm), "<", "valid compare op formatted");
		}
		rz_asm_op_fini(&aop);
	}
	rz_bin_file_delete(bin, bf_ext);
	rz_buf_free(buf_ext);

	// 2) Python 2.7 .pyc (ops->bits == 16): test 2-byte truncated buffer (< 3) and non-tuple consts/names/varnames
	const ut8 pyc27_bad_lists[] = {
		0x03, 0xf3, 0x0d, 0x0a, // Python 2.7 magic
		0x00, 0x00, 0x00, 0x00, // mtime
		'c',
		0x00, 0x00, 0x00, 0x00, // argcount
		0x00, 0x00, 0x00, 0x00, // nlocals
		0x02, 0x00, 0x00, 0x00, // stacksize
		0x00, 0x00, 0x00, 0x00, // flags
		's', 0x09, 0x00, 0x00, 0x00, // code (9 bytes = 3 x 3-byte ops)
		0x64, 0x00, 0x00, // LOAD_CONST 0
		0x65, 0x00, 0x00, // LOAD_NAME 0
		0x7c, 0x00, 0x00, // LOAD_FAST 0
		'i', 0x01, 0x00, 0x00, 0x00, // consts: TYPE_INT (not tuple!)
		'i', 0x02, 0x00, 0x00, 0x00, // names: TYPE_INT (not tuple!)
		'i', 0x03, 0x00, 0x00, 0x00, // varnames: TYPE_INT (not tuple!)
		'(', 0x00, 0x00, 0x00, 0x00, // freevars
		'(', 0x00, 0x00, 0x00, 0x00, // cellvars
		's', 0x03, 0x00, 0x00, 0x00, 'a', '.', 'p', // filename
		's', 0x01, 0x00, 0x00, 0x00, 'm', // name
		0x01, 0x00, 0x00, 0x00, // firstlineno
		's', 0x00, 0x00, 0x00, 0x00 // lnotab
	};
	RzBuffer *buf27 = rz_buf_new_with_bytes(pyc27_bad_lists, sizeof(pyc27_bad_lists));
	mu_assert_notnull(buf27, "pyc27 buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyc27_bad_lists.pyc";
	RzBinFile *bf27 = rz_bin_open_buf(bin, buf27, &opt);
	mu_assert_notnull(bf27, "open pyc27");
	const RzPVector /*<RzBinAddr *>*/ *entries27 = rz_bin_object_get_entries(bf27->o);
	mu_assert_notnull(entries27, "pyc27 entries");
	ut64 pc27 = ((RzBinAddr *)rz_pvector_at(entries27, 0))->vaddr;

	rz_asm_set_cpu(a, bf27->o->info->cpu);
	mu_assert_true(rz_asm_set_bits(a, bf27->o->info->bits), "asm bits 2.7");

	const ut8 code27[] = { 0x64, 0x00, 0x00, 0x65, 0x00, 0x00, 0x7c, 0x00, 0x00 };
	// 2-byte truncated buffer for 16-bit oparg must return 0
	rz_asm_set_pc(a, pc27);
	mu_assert_eq(rz_asm_disassemble(a, &aop, code27, 2), 0, "pyc27 2-byte truncated rejected");
	rz_asm_op_fini(&aop);

	for (size_t off = 0; off < sizeof(code27); off += 3) {
		rz_asm_set_pc(a, pc27 + off);
		mu_assert_eq(rz_asm_disassemble(a, &aop, code27 + off, 3), 3, "pyc27 non-tuple lists handled");
		rz_asm_op_fini(&aop);
	}
	rz_bin_file_delete(bin, bf27);
	rz_buf_free(buf27);

	// 3) Python 3.11 valid localsplusnames/kinds (local, cell, free) + non-string kinds + oversized string length
	const ut8 pyc311_valid[] = {
		0xa7, 0x0d, 0x0d, 0x0a,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		'c',
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		's', 0x02, 0x00, 0x00, 0x00, 0x09, 0x00,
		')', 0x00, ')', 0x00,
		')', 0x03, 'z', 0x01, 'a', 'z', 0x01, 'b', 'z', 0x01, 'c',
		's', 0x03, 0x00, 0x00, 0x00, 0x20, 0x40, 0x80,
		'z', 0x01, 'f', 'z', 0x01, 'm', 'z', 0x01, 'm',
		0x01, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00
	};
	RzBuffer *buf311v = rz_buf_new_with_bytes(pyc311_valid, sizeof(pyc311_valid));
	mu_assert_notnull(buf311v, "pyc311_valid buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyc311_valid.pyc";
	RzBinFile *bf311v = rz_bin_open_buf(bin, buf311v, &opt);
	mu_assert_notnull(bf311v, "open pyc311_valid");
	rz_bin_file_delete(bin, bf311v);
	rz_buf_free(buf311v);

	const ut8 pyc311_bad_kinds[] = {
		0xa7, 0x0d, 0x0d, 0x0a,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		'c',
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		's', 0x02, 0x00, 0x00, 0x00, 0x09, 0x00,
		')', 0x00, ')', 0x00,
		')', 0x01, 'z', 0x01, 'a',
		'i', 0x01, 0x00, 0x00, 0x00, // localspluskinds: TYPE_INT (invalid!)
		'z', 0x01, 'f', 'z', 0x01, 'm', 'z', 0x01, 'm',
		0x01, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00,
		's', 0x00, 0x00, 0x00, 0x00
	};
	RzBuffer *buf311k = rz_buf_new_with_bytes(pyc311_bad_kinds, sizeof(pyc311_bad_kinds));
	mu_assert_notnull(buf311k, "pyc311_bad_kinds buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyc311_bad_kinds.pyc";
	RzBinFile *bf311k = rz_bin_open_buf(bin, buf311k, &opt);
	if (bf311k) {
		rz_bin_file_delete(bin, bf311k);
	}
	rz_buf_free(buf311k);

	// 4) Oversized TYPE_STRING (n = 0x7fffffff >= ST32_MAX)
	const ut8 pyc36_huge_str[] = {
		0x33, 0x0d, 0x0d, 0x0a,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		's', 0xff, 0xff, 0xff, 0x7f
	};
	RzBuffer *buf_hs = rz_buf_new_with_bytes(pyc36_huge_str, sizeof(pyc36_huge_str));
	mu_assert_notnull(buf_hs, "pyc36_huge_str buf");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "pyc36_huge_str.pyc";
	RzBinFile *bf_hs = rz_bin_open_buf(bin, buf_hs, &opt);
	if (bf_hs) {
		rz_bin_file_delete(bin, bf_hs);
	}
	rz_buf_free(buf_hs);

	rz_core_free(core);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_luajit_malformed_header_and_kgc);
	mu_run_test(test_luajit_valid_and_truncated_variants);
	mu_run_test(test_luac_long_const_analysis_no_overflow);
	mu_run_test(test_pyc_disasm_and_marshal_safety);
	mu_run_test(test_pyc_extended_disasm_and_marshal);
	return tests_passed != tests_run;
}

mu_main(all_tests)
