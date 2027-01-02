// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util.h>
#include "minunit.h"

static bool test_eh_lsda_empty(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_file_open(core, "malloc://0x100", RZ_PERM_RW, 0);
	RzPVector *handlers = rz_core_analysis_parse_eh_lsda(core);
	mu_assert_notnull(handlers, "returns empty vector");
	mu_assert_eq(rz_pvector_len(handlers), 0, "0 handlers on raw buffer");
	rz_pvector_free(handlers);
	rz_core_free(core);
	mu_end;
}

static bool test_eh_lsda_itanium_multi_clause(void) {
	// Exercise @LPStart override, TType indirect/absptr resolution, chained action records (typed catch + catch-all + cleanup + filter)
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_file_open(core, "malloc://0x1000", RZ_PERM_RW, 0);
	rz_core_bin_load(core, NULL, 0);

	// Place a fake GOT slot at 0x400 pointing to RTTI typeinfo symbol at 0x500
	ut8 got_ptr[8];
	rz_write_le64(got_ptr, 0x500ULL);
	rz_io_write_at(core->io, 0x400, got_ptr, sizeof(got_ptr));
	rz_flag_set(core->flags, "obj._ZTISt9exception", 0x500ULL, 8);

	// Build LSDA at VA 0x200:
	//   lp_enc = udata4 (0x03), lp_start = 0x1000
	//   tt_enc = indirect | udata4 (0x83)
	//   cs_enc = udata2 (0x02)
	//   1 call-site: start=0x10, len=0x20, lpad=0x40, action=1
	//   action chain at act_table:
	//     [0]: tt_idx=1, next=+2 -> points to [2]
	//     [2]: tt_idx=2, next=+2 -> points to [4]
	//     [4]: tt_idx=-1 (filter), next=+2 -> points to [6]
	//     [6]: tt_idx=0 (cleanup), next=0
	//   TType table (2 entries of udata4, growing backwards from tt_base):
	//     TType[2] = 0x00000000 (catch-all)
	//     TType[1] = 0x00000400 (indirect GOT -> 0x500 -> obj._ZTISt9exception)
	ut8 lsda[64];
	memset(lsda, 0, sizeof(lsda));
	size_t p = 0;
	lsda[p++] = 0x03; // lp_enc = udata4
	rz_write_le32(lsda + p, 0x1000);
	p += 4;
	lsda[p++] = 0x83; // tt_enc = indirect | udata4
	size_t tt_off_pos = p++;
	lsda[p++] = 0x02; // cs_enc = udata2
	lsda[p++] = 7; // cs_len = 2+2+2+1
	rz_write_le16(lsda + p, 0x10);
	p += 2;
	rz_write_le16(lsda + p, 0x20);
	p += 2;
	rz_write_le16(lsda + p, 0x40);
	p += 2;
	lsda[p++] = 1; // cs_action = 1
	// Action records (8 bytes)
	lsda[p++] = 1; // tt_idx = 1
	lsda[p++] = 1; // next_off = +1 -> +1 from next_field lands on byte after next_off
	lsda[p++] = 2; // tt_idx = 2
	lsda[p++] = 1; // next_off = +1
	lsda[p++] = 0x7f; // tt_idx = -1 (SLEB128)
	lsda[p++] = 1; // next_off = +1
	lsda[p++] = 0; // tt_idx = 0 (cleanup)
	lsda[p++] = 0; // next_off = 0
	// TType table (2 * 4 bytes)
	rz_write_le32(lsda + p, 0x00000000); // TType[2]
	p += 4;
	rz_write_le32(lsda + p, 0x00000400); // TType[1]
	p += 4;
	lsda[tt_off_pos] = (ut8)(p - (tt_off_pos + 1));

	RzPVector *out = rz_pvector_new((RzPVectorFree)rz_core_eh_handler_free);
	mu_assert_notnull(out, "out");
	rz_core_eh_parse_itanium_lsda(core, lsda, p, 0x200, 0x900, 8, false, out);
	mu_assert_eq(rz_pvector_len(out), 4, "4 chained clauses parsed");
	const RzCoreEhHandler *h0 = rz_pvector_at(out, 0);
	const RzCoreEhHandler *h1 = rz_pvector_at(out, 1);
	const RzCoreEhHandler *h2 = rz_pvector_at(out, 2);
	const RzCoreEhHandler *h3 = rz_pvector_at(out, 3);
	mu_assert_eq(h0->try_start, 0x910ULL, "try_start relative to fcn_start");
	mu_assert_eq(h0->try_end, 0x930ULL, "try_end relative to fcn_start");
	mu_assert_eq(h0->handler_addr, 0x1040ULL, "lpad relative to lp_start");
	mu_assert_streq(h0->catch_type, "obj._ZTISt9exception", "indirect GOT RTTI resolved");
	mu_assert_true(h1->is_catch_all, "NULL TType is catch-all");
	mu_assert_streq(h2->catch_type, "filter_-1", "negative filter index recorded");
	mu_assert_true(h3->is_cleanup, "tt_idx 0 is cleanup");
	rz_pvector_free(out);
	rz_core_free(core);
	mu_end;
}

static bool test_eh_lsda_msvc_fh4_synthetic(void) {
	// Exercise MSVC __CxxFrameHandler4 (FH4) compressed varints (1/2/3/4/5-byte) + TryBlockMap4 + HandlerType4
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_file_open(core, "malloc://0x2000", RZ_PERM_RW, 0);
	rz_core_bin_load(core, NULL, 0);

	ut8 img[0x2000];
	memset(img, 0, sizeof(img));
	// TypeDescriptor at RVA 0x0500: [vftable:8][spare:8][".?AVMyError@@\0"]
	memcpy(img + 0x0500 + 16, ".?AVMyError@@", 14);

	// FuncInfo4 at RVA 0x0100: bFlags = 0x10 (TryBlockMap) | 0x08 (UnwindMap) | 0x04 (BBT)
	size_t p = 0x0100;
	img[p++] = 0x1C;
	img[p++] = 0x00; // BBT = 0 (1-byte varint)
	rz_write_le32(img + p, 0x0000); // UnwindMap RVA = 0
	p += 4;
	rz_write_le32(img + p, 0x0200); // TryBlockMap RVA = 0x0200

	// TryBlockMap4 at RVA 0x0200: nTry = 1 (encoded as 1<<1 = 2)
	p = 0x0200;
	img[p++] = 2; // 1 try block
	// tryLow = 0 (1B), tryHigh = 1 (2B varint: (1<<2)|1 = 5), catchHigh = 2 (3B varint: (2<<3)|3 = 19)
	img[p++] = 0;
	rz_write_le16(img + p, (1 << 2) | 1);
	p += 2;
	img[p++] = (2 << 3) | 3;
	img[p++] = 0;
	img[p++] = 0;
	rz_write_le32(img + p, 0x0300); // HandlerArray RVA = 0x0300

	// HandlerArray4 at RVA 0x0300: nCatches = 2 (encoded as 2<<1 = 4)
	p = 0x0300;
	img[p++] = 4;
	// Catch 0: typed catch (.?AVMyError@@) with adornments (4B varint), dispType, dispObj (5B varint), dispHandler, 1 contAddr
	img[p++] = 0x01 | 0x02 | 0x04 | (1 << 4);
	rz_write_le32(img + p, (8 << 4) | 7); // adorn = 8 (4-byte varint)
	p += 4;
	rz_write_le32(img + p, 0x0500); // dispType -> TypeDescriptor
	p += 4;
	img[p++] = 0x0f; // 5-byte varint prefix
	rz_write_le32(img + p, 0x20); // dispObj = 0x20
	p += 4;
	rz_write_le32(img + p, 0x0800); // dispHandler = 0x0800
	p += 4;
	img[p++] = 0x04; // contAddr (1-byte varint)
	// Catch 1: catch-all (no dispType) with dispHandler = 0x0840
	img[p++] = 0x00;
	rz_write_le32(img + p, 0x0840);
	p += 4;

	rz_io_write_at(core->io, 0, img, sizeof(img));

	RzPVector *out = rz_pvector_new((RzPVectorFree)rz_core_eh_handler_free);
	mu_assert_notnull(out, "out");
	rz_core_eh_parse_msvc_fh4(core, 0x0, 0x0600, 0x0700, 0x0100, out);
	mu_assert_eq(rz_pvector_len(out), 2, "2 FH4 catch handlers parsed");
	const RzCoreEhHandler *c0 = rz_pvector_at(out, 0);
	const RzCoreEhHandler *c1 = rz_pvector_at(out, 1);
	mu_assert_eq(c0->kind, RZ_CORE_EH_MSVC_FH4, "FH4 kind");
	mu_assert_eq(c0->handler_addr, 0x0800ULL, "FH4 handler[0] VA");
	mu_assert_streq(c0->catch_type, ".?AVMyError@@", "FH4 TypeDescriptor resolved");
	mu_assert_eq(c1->handler_addr, 0x0840ULL, "FH4 handler[1] VA");
	mu_assert_true(c1->is_catch_all, "FH4 catch-all");
	rz_pvector_free(out);
	rz_core_free(core);
	mu_end;
}

static bool test_eh_lsda_itanium_edge_cases(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_file_open(core, "malloc://0x1000", RZ_PERM_RW, 0);
	rz_core_bin_load(core, NULL, 0);

	RzPVector *out = rz_pvector_new((RzPVectorFree)rz_core_eh_handler_free);
	mu_assert_notnull(out, "out");

	// 1. pcrel|sdata8 with INT64_MAX wraps without signed overflow UB; cs_action=UT64_MAX ignored safely
	ut8 lsda1[64];
	memset(lsda1, 0, sizeof(lsda1));
	size_t p = 0;
	lsda1[p++] = 0x1c; // lp_enc = pcrel | sdata8
	rz_write_le64(lsda1 + p, (ut64)ST64_MAX);
	p += 8;
	lsda1[p++] = 0xff; // tt_enc = omit
	lsda1[p++] = 0x02; // cs_enc = udata2
	lsda1[p++] = 2 + 2 + 2 + 10; // cs_len
	rz_write_le16(lsda1 + p, 0x10);
	p += 2;
	rz_write_le16(lsda1 + p, 0x20);
	p += 2;
	rz_write_le16(lsda1 + p, 0x04);
	p += 2;
	// ULEB128 for UT64_MAX (10 bytes)
	for (int i = 0; i < 9; i++) {
		lsda1[p++] = 0xff;
	}
	lsda1[p++] = 0x01;
	rz_core_eh_parse_itanium_lsda(core, lsda1, p, 0x200, 0x900, 8, false, out);
	mu_assert_eq(rz_pvector_len(out), 0, "wrapping cs_action rejected");

	// 2. next_off = INT64_MAX and tt_enc = omit (tt_idx = 1 must NOT be marked catch-all)
	ut8 lsda2[64];
	memset(lsda2, 0, sizeof(lsda2));
	p = 0;
	lsda2[p++] = 0xff; // lp_enc = omit
	lsda2[p++] = 0xff; // tt_enc = omit
	lsda2[p++] = 0x02; // cs_enc = udata2
	lsda2[p++] = 7; // cs_len
	rz_write_le16(lsda2 + p, 0x00);
	p += 2;
	rz_write_le16(lsda2 + p, 0x10);
	p += 2;
	rz_write_le16(lsda2 + p, 0x20);
	p += 2;
	lsda2[p++] = 1; // cs_action = 1
	lsda2[p++] = 1; // tt_idx = 1
	// SLEB128 for ST64_MAX (10 bytes)
	for (int i = 0; i < 9; i++) {
		lsda2[p++] = 0xff;
	}
	lsda2[p++] = 0x00;
	rz_core_eh_parse_itanium_lsda(core, lsda2, p, 0x200, 0x900, 8, false, out);
	mu_assert_eq(rz_pvector_len(out), 1, "single action parsed before INT64_MAX stop");
	const RzCoreEhHandler *h = rz_pvector_at(out, 0);
	mu_assert_false(h->is_catch_all, "omitted TType is not catch-all");
	mu_assert_null(h->catch_type, "omitted TType has NULL catch_type");
	rz_pvector_clear(out);

	// 3. tt_idx = (1ULL << 62) + 1 (wraps delta if unchecked) and next_off = INT64_MIN
	ut8 lsda3[64];
	memset(lsda3, 0, sizeof(lsda3));
	p = 0;
	lsda3[p++] = 0xff; // lp_enc = omit
	lsda3[p++] = 0x03; // tt_enc = udata4 (esz = 4)
	size_t tt_off_pos = p++;
	lsda3[p++] = 0x02; // cs_enc = udata2
	lsda3[p++] = 7; // cs_len
	rz_write_le16(lsda3 + p, 0x00);
	p += 2;
	rz_write_le16(lsda3 + p, 0x10);
	p += 2;
	rz_write_le16(lsda3 + p, 0x20);
	p += 2;
	lsda3[p++] = 1; // cs_action = 1
	// SLEB128 for (1ULL << 62) + 1 = 0x4000000000000001
	lsda3[p++] = 0x81;
	for (int i = 0; i < 7; i++) {
		lsda3[p++] = 0x80;
	}
	lsda3[p++] = 0xc0; // bit 62 set, continuation for 10th byte sign=0
	lsda3[p++] = 0x00;
	// SLEB128 for ST64_MIN (10 bytes: nine 0x80, then 0x7f)
	for (int i = 0; i < 9; i++) {
		lsda3[p++] = 0x80;
	}
	lsda3[p++] = 0x7f;
	// TType[1] = 0x00000000 (would be read if delta wrapped to 4)
	rz_write_le32(lsda3 + p, 0x00000000);
	p += 4;
	lsda3[tt_off_pos] = (ut8)(p - (tt_off_pos + 1));
	rz_core_eh_parse_itanium_lsda(core, lsda3, p, 0x200, 0x900, 8, false, out);
	mu_assert_eq(rz_pvector_len(out), 1, "overflowing tt_idx recorded without catch-all");
	h = rz_pvector_at(out, 0);
	mu_assert_false(h->is_catch_all, "overflowing tt_idx is not catch-all");
	mu_assert_null(h->catch_type, "overflowing tt_idx has NULL catch_type");
	rz_pvector_clear(out);

	// 4. Unsupported tt_enc (uleb128) is not catch-all
	ut8 lsda4[32];
	memset(lsda4, 0, sizeof(lsda4));
	p = 0;
	lsda4[p++] = 0xff; // lp_enc = omit
	lsda4[p++] = 0x01; // tt_enc = uleb128
	lsda4[p++] = 10; // tt_off
	lsda4[p++] = 0x02; // cs_enc = udata2
	lsda4[p++] = 7;
	rz_write_le16(lsda4 + p, 0x00);
	p += 2;
	rz_write_le16(lsda4 + p, 0x10);
	p += 2;
	rz_write_le16(lsda4 + p, 0x20);
	p += 2;
	lsda4[p++] = 1; // cs_action
	lsda4[p++] = 1; // tt_idx = 1
	lsda4[p++] = 0; // next_off = 0
	lsda4[p++] = 0; // dummy ttype
	rz_core_eh_parse_itanium_lsda(core, lsda4, p, 0x200, 0x900, 8, false, out);
	mu_assert_eq(rz_pvector_len(out), 1, "unsupported tt_enc recorded");
	h = rz_pvector_at(out, 0);
	mu_assert_false(h->is_catch_all, "unsupported tt_enc is not catch-all");
	mu_assert_null(h->catch_type, "unsupported tt_enc has NULL catch_type");

	rz_pvector_free(out);
	rz_core_free(core);
	mu_end;
}

static bool test_eh_lsda_msvc_fh4_unreadable_type(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_file_open(core, "malloc://0x1000", RZ_PERM_RW, 0);
	rz_core_bin_load(core, NULL, 0);

	ut8 img[0x1000];
	memset(img, 0, sizeof(img));
	// Non-printable TypeDescriptor name at RVA 0x0500
	img[0x0500 + 16] = 0x01;
	img[0x0500 + 17] = 0x02;

	size_t p = 0x0100;
	img[p++] = 0x10; // TryBlockMap only
	rz_write_le32(img + p, 0x0200);

	p = 0x0200;
	img[p++] = 2; // 1 try block
	img[p++] = 0; // tryLow
	img[p++] = 2; // tryHigh
	img[p++] = 4; // catchHigh
	rz_write_le32(img + p, 0x0300);

	p = 0x0300;
	img[p++] = 2; // 1 catch
	img[p++] = 0x02; // has dispType
	rz_write_le32(img + p, 0x0500);
	p += 4;
	rz_write_le32(img + p, 0x0800);

	rz_io_write_at(core->io, 0, img, sizeof(img));

	RzPVector *out = rz_pvector_new((RzPVectorFree)rz_core_eh_handler_free);
	mu_assert_notnull(out, "out");
	rz_core_eh_parse_msvc_fh4(core, 0x0, 0x0600, 0x0700, 0x0100, out);
	mu_assert_eq(rz_pvector_len(out), 1, "1 FH4 handler parsed");
	const RzCoreEhHandler *c0 = rz_pvector_at(out, 0);
	mu_assert_false(c0->is_catch_all, "unreadable dispType is not catch-all");
	mu_assert_null(c0->catch_type, "unreadable dispType has NULL catch_type");
	rz_pvector_free(out);
	rz_core_free(core);
	mu_end;
}

static bool test_eh_lsda_msvc_fh4_large_table(void) {
	// Exercise dynamic FH4 TryBlockMap buffer beyond 512 bytes (80 try blocks * 7 bytes = 562 bytes)
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_file_open(core, "malloc://0x2000", RZ_PERM_RW, 0);
	rz_core_bin_load(core, NULL, 0);

	ut8 img[0x2000];
	memset(img, 0, sizeof(img));

	// FuncInfo4 at 0x0100: bFlags = 0x10 (TryBlockMap), tryMapRVA = 0x0200
	size_t p = 0x0100;
	img[p++] = 0x10;
	rz_write_le32(img + p, 0x0200);

	// HandlerArray4 at 0x1000: 1 catch-all handler at 0x1800
	p = 0x1000;
	img[p++] = 2; // nCatches = 1
	img[p++] = 0; // hflags = 0 (catch-all)
	rz_write_le32(img + p, 0x1800);

	// TryBlockMap4 at 0x0200: 80 try blocks (encoded as 2-byte varint: (80 << 2) | 1 = 0x141)
	const ut32 n_try = 80;
	p = 0x0200;
	rz_write_le16(img + p, (ut16)((n_try << 2) | 1));
	p += 2;
	for (ut32 t = 0; t < n_try; t++) {
		img[p++] = 0; // tryLow = 0 (1B)
		img[p++] = 2; // tryHigh = 1 (1B)
		img[p++] = 4; // catchHigh = 2 (1B)
		rz_write_le32(img + p, 0x1000); // hand_rva (4B) -> 7B per entry, 562B total > 512B
		p += 4;
	}

	rz_io_write_at(core->io, 0, img, sizeof(img));

	RzPVector *out = rz_pvector_new((RzPVectorFree)rz_core_eh_handler_free);
	mu_assert_notnull(out, "out");
	rz_core_eh_parse_msvc_fh4(core, 0x0, 0x0600, 0x0700, 0x0100, out);
	mu_assert_eq(rz_pvector_len(out), n_try, "all 80 FH4 try blocks parsed without 512-byte truncation");
	rz_pvector_free(out);
	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_eh_lsda_itanium_multi_clause);
	mu_run_test(test_eh_lsda_itanium_edge_cases);
	mu_run_test(test_eh_lsda_msvc_fh4_synthetic);
	mu_run_test(test_eh_lsda_msvc_fh4_unreadable_type);
	mu_run_test(test_eh_lsda_msvc_fh4_large_table);
	mu_run_test(test_eh_lsda_empty);
	return tests_passed != tests_run;
}

mu_main(all_tests)
