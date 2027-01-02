// SPDX-FileCopyrightText: 2020 Khairulmizam Samsudin <xource@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_reg.h>
#include "minunit.h"

bool test_rz_reg_set_profile_string(void) {
	RzReg *reg;

	reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	rz_reg_set_profile_string(reg,
		"=PC eip\n"
		"gpr eip .32 0 0");
	const char *name = rz_reg_get_name(reg, RZ_REG_NAME_PC);
	mu_assert_streq(name, "eip", "PC register alias is eip");

	mu_assert_eq(rz_reg_set_profile_string(reg, "gpr eax .32 24 0"),
		true, "define eax register");

	mu_assert_eq(rz_reg_setv(reg, "eax", 1234),
		true, "set eax register value to 1234");

	ut64 value = rz_reg_getv(reg, "eax");
	mu_assert_eq(value, 1234, "get eax register value");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_set_profile_string_fields(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	mu_assert_true(rz_reg_set_profile_string(reg,
			       "# profile comment line\n"
			       "###\n"
			       "#comment#another\n"
			       " \t  \t \n"
			       "\n"
			       "=PC\tpc\n"
			       "gpr\tpc\t.32\t0\t0\n"
			       "gpr   r0    .32   4    0   # first   register  \n"
			       "gpr\tr1\t.32\t8\t0\t#second register\n"
			       "gpr\tr2\t.32\t20\t0#glued comment\n"
			       "ctr \t csr\t .32 \t12\t0\t# Control status register\n"
			       "flg\tzf\t.1\t16.0\t0\tz\n"
			       "gpr\tr3\t.32\t24\t0\t###\n"
			       "gpr\tr4\t.32\t28\t0\t#comment#another\n"),
		"set profile with comments and flags");
	mu_assert_streq(rz_reg_get_name(reg, RZ_REG_NAME_PC), "pc", "PC alias");

	RzRegItem *item = rz_reg_get(reg, "r0", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "r0 exists");
	mu_assert_eq(item->offset, 4 * 8, "r0 offset");
	mu_assert_eq(item->size, 32, "r0 size");
	mu_assert_streq(item->comment, "first   register", "r0 comment is trimmed, inner spaces kept");
	mu_assert_null(item->flags, "r0 has no flags");

	item = rz_reg_get(reg, "r1", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "r1 exists");
	mu_assert_streq(item->comment, "second register", "comment without space after #");

	item = rz_reg_get(reg, "r2", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "r2 exists");
	mu_assert_eq(item->packed_size, 0, "r2 packed size is not swallowed by a glued comment");
	mu_assert_streq(item->comment, "glued comment", "# directly after a field starts the comment");

	item = rz_reg_get(reg, "csr", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "csr exists with mixed spaces and tabs");
	mu_assert_eq(item->offset, 12 * 8, "csr offset");
	mu_assert_streq(item->comment, "Control status register", "csr comment");

	item = rz_reg_get(reg, "zf", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "zf exists");
	mu_assert_eq(item->offset, 16 * 8, "zf offset");
	mu_assert_eq(item->size, 1, "zf size");
	mu_assert_streq(item->flags, "z", "zf flags");
	mu_assert_null(item->comment, "zf has no comment");

	item = rz_reg_get(reg, "r3", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "r3 exists");
	mu_assert_eq(item->offset, 24 * 8, "r3 offset");
	mu_assert_streq(item->comment, "##", "only the first # starts the comment");

	item = rz_reg_get(reg, "r4", RZ_REG_TYPE_ANY);
	mu_assert_notnull(item, "r4 exists");
	mu_assert_eq(item->offset, 28 * 8, "r4 offset");
	mu_assert_streq(item->comment, "comment#another", "a later # is part of the comment");

	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_profile_comments(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "create register profile");
	const char *profile =
		"# profile \"quoted\" C:\\regs\r\n"
		"=PC pc\n"
		" \t# indented # comment \t\r\n"
		"gpr pc .32 0 0 # inline comment\n"
		"# final comment";
	const char *comments =
		"# profile \"quoted\" C:\\regs\n"
		"# indented # comment\n"
		"# final comment\n";
	mu_assert_true(rz_reg_set_profile_string(reg, profile), "parse commented profile");
	mu_assert_streq(reg->reg_profile_cmt, comments, "retain full-line comments");
	RzRegItem *pc = rz_reg_get(reg, "pc", RZ_REG_TYPE_GPR);
	mu_assert_notnull(pc, "parse register after comments");
	mu_assert_streq(pc->comment, "inline comment", "retain per-register comment separately");
	mu_assert_true(rz_reg_set_profile_string(reg, profile), "reuse cached profile");
	mu_assert_streq(reg->reg_profile_cmt, comments, "do not duplicate cached comments");
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr r0 .32 0 0\n"), "replace profile");
	mu_assert_null(reg->reg_profile_cmt, "clear comments on profile replacement");
	mu_assert_true(rz_reg_set_profile_string(reg, "# only a comment"), "comment-only profile");
	mu_assert_streq(reg->reg_profile_cmt, "# only a comment\n", "unterminated comment");
	mu_assert_true(rz_reg_set_profile_string(reg, ""), "empty profile");
	mu_assert_null(reg->reg_profile_cmt, "clear comments on empty profile");
	mu_assert_false(rz_reg_set_profile_string(reg, "# discarded\ninvalid pc .32 0 0\n"),
		"reject invalid register type");
	mu_assert_null(reg->reg_profile_cmt, "discard comments from a failed parse");
	mu_assert_null(reg->reg_profile_str, "do not cache a failed profile");
	mu_assert_true(rz_reg_set_profile_string(reg, profile), "load profile after parse failure");
	mu_assert_streq(reg->reg_profile_cmt, comments, "retain comments after recovery");
	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_get_value_gpr(void) {
	RzReg *reg;
	ut64 value;

	reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	rz_reg_set_profile_string(reg,
		"gpr eax .32 0 0\n\
		gpr	ax	.16	0	0\n\
		gpr	ah	.8	1	0\n\
		gpr	al	.8	0	0\n\
		gpr	ebx	.32	40	0\n\
		gpr	bx	.16	40	0\n\
		gpr	bh	.8	41	0\n\
		gpr	bl	.8	40	0");

	mu_assert_eq(rz_reg_setv(reg, "eax", 0x01234567),
		true, "set eax register value to 0x01234567");

	value = rz_reg_getv(reg, "eax");
	mu_assert_eq(value, 0x01234567, "get eax register value");

	value = rz_reg_getv(reg, "ax");
	mu_assert_eq(value, 0x4567, "get ax register value");

	value = rz_reg_getv(reg, "ah");
	mu_assert_eq(value, 0x45, "get ah register value");

	value = rz_reg_getv(reg, "al");
	mu_assert_eq(value, 0x67, "get al register value");

	mu_assert_eq(rz_reg_setv(reg, "ebx", 0x89ab0000),
		true, "set ebx register value to 0x89ab0000");

	value = rz_reg_getv(reg, "ebx");
	mu_assert_eq(value, 0x89ab0000, "get ebx register value");

	mu_assert_eq(rz_reg_setv(reg, "bh", 0xcd),
		true, "set bh register value to 0xcd");

	mu_assert_eq(rz_reg_setv(reg, "bl", 0xef),
		true, "set bh register value to 0xef");

	value = rz_reg_getv(reg, "bx");
	mu_assert_eq(value, 0xcdef, "get bx register value");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_get_value_flag(void) {
	RzReg *reg;
	RzRegItem *r;
	ut64 value;

	reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	rz_reg_set_profile_string(reg,
		"gpr	eflags	.32	0		0	c1p.a.zstido.n.rv\n\
		gpr		flags	.16	0		0\n\
		gpr		cf		.1	.0	0	carry\n\
		gpr		pf		.1	.2	0	parity\n\
		gpr		af		.1	.4	0	adjust\n\
		gpr		zf		.1	.6	0	zero\n\
		gpr		sf		.1	.7	0	sign\n\
		gpr		tf		.1	.8	0	trap\n\
		gpr		if		.1	.9	0	interrupt\n\
		gpr		df		.1	.10	0	direction\n\
		gpr		of		.1	.11	0	overflow");

	r = rz_reg_get(reg, "eflags", RZ_REG_TYPE_FLG);
	rz_reg_set_value(reg, r, 0x00000346);

	value = rz_reg_getv(reg, "cf");
	mu_assert_eq(value, 0, "get cf flag value");

	value = rz_reg_getv(reg, "pf");
	mu_assert_eq(value, 1, "get pf flag value");

	value = rz_reg_getv(reg, "af");
	mu_assert_eq(value, 0, "get af flag value");

	value = rz_reg_getv(reg, "zf");
	mu_assert_eq(value, 1, "get zf flag value");

	value = rz_reg_getv(reg, "sf");
	mu_assert_eq(value, 0, "get sf flag value");

	value = rz_reg_getv(reg, "tf");
	mu_assert_eq(value, 1, "get tf flag value");

	value = rz_reg_getv(reg, "df");
	mu_assert_eq(value, 0, "get df flag value");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_get(void) {
	RzReg *reg;
	RzRegItem *r;

	reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	bool success = rz_reg_set_profile_string(reg,
		"gpr	eax		.32	24	0\n\
		fpu		sf0		.32	304	0\n\
		xmm		xmm0	.64	160	4");
	mu_assert_eq(success, true, "define eax, sf0 and xmm0 register");

	r = rz_reg_get(reg, "sf0", RZ_REG_TYPE_FPU);
	mu_assert_streq(r->name, "sf0", "found sf0 as RZ_REG_TYPE_FPU");
	mu_assert_eq(r->type, RZ_REG_TYPE_FPU, "sf0 type is RZ_REG_TYPE_FPU");

	r = rz_reg_get(reg, "xmm0", RZ_REG_TYPE_XMM);
	mu_assert_streq(r->name, "xmm0", "found xmm0 as RZ_REG_TYPE_XMM");
	mu_assert_eq(r->type, RZ_REG_TYPE_XMM, "xmm0 type is RZ_REG_TYPE_XMM");

	r = rz_reg_get(reg, "xmm0", -1);
	mu_assert_streq(r->name, "xmm0", "found xmm0");
	mu_assert_eq(r->type, RZ_REG_TYPE_XMM, "xmm0 type is RZ_REG_TYPE_XMM");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_get_by_role(void) {
	RzReg *reg;
	RzRegItem *r;

	reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	bool success = rz_reg_set_profile_string(reg,
		"=PC eip\n"
		"=SP esp\n"
		"gpr	eip		.32	0	0\n"
		"gpr	esp		.32	4	0\n"
		"gpr	eax		.32	8	0");
	mu_assert_eq(success, true, "load profile");

	r = rz_reg_get_by_role(reg, RZ_REG_NAME_PC);
	mu_assert_notnull(r, "rz_reg_get_by_role pc");
	mu_assert_streq(r->name, "eip", "rz_reg_get_by_role pc");

	r = rz_reg_get_by_role(reg, RZ_REG_NAME_SP);
	mu_assert_notnull(r, "rz_reg_get_by_role sp");
	mu_assert_streq(r->name, "esp", "rz_reg_get_by_role sp");

	r = rz_reg_get_by_role(reg, RZ_REG_NAME_BP);
	mu_assert_null(r, "rz_reg_get_by_role bp (nonexistent)");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_get_list(void) {
	RzReg *reg;
	const RzList *l;
	int mask;

	reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	bool success = rz_reg_set_profile_string(reg,
		"gpr		eax		.32	24	0\n\
		fpu			sf0		.32	304	0\n\
		xmm@fpu		xmm0	.64	160	4");
	mu_assert_eq(success, true, "define eax, sf0 and xmm0 register");

	mask = ((int)1 << RZ_REG_TYPE_XMM);
	mu_assert_eq((reg->regset[RZ_REG_TYPE_FPU].maskregstype & mask), mask,
		"xmm0 stored as RZ_REG_TYPE_FPU");

	l = rz_reg_get_list(reg, RZ_REG_TYPE_XMM);
	mu_assert_eq(rz_list_length(l), 2, "sf0 and xmm0 stored as RZ_REG_TYPE_FPU");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_get_bv(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	rz_reg_set_profile_string(reg,
		"gpr	eax .32 0 0\n"
		"gpr	ax	.16	0	0\n"
		"gpr	ah	.8	1	0\n"
		"gpr	al	.8	0	0\n"
		"gpr	ebx	.32	40	0\n"
		"gpr	bx	.16	40	0\n"
		"gpr	bh	.8	41	0\n"
		"gpr	bl	.8	40	0\n"
		"gpr	cf	.1	8	0\n"
		"gpr	zf	.1	8.1	0\n");

	rz_reg_setv(reg, "eax", 0x01234567);
	rz_reg_setv(reg, "ebx", 0x89abcdef);

	RzBitVector *bv = rz_reg_get_bv(reg, rz_reg_get(reg, "eax", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 32, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x01234567, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "ax", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 16, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x4567, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "ah", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 8, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x45, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "al", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 8, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x67, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "ebx", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 32, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x89abcdef, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "bx", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 16, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0xcdef, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "bh", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 8, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0xcd, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "bl", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 8, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0xef, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "cf", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 1, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x0, "bv value");
	rz_bv_free(bv);
	rz_reg_setv(reg, "cf", 0x1);
	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "cf", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 1, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x1, "bv value");
	rz_bv_free(bv);

	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "zf", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 1, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x0, "bv value");
	rz_bv_free(bv);
	rz_reg_setv(reg, "zf", 0x1);
	bv = rz_reg_get_bv(reg, rz_reg_get(reg, "zf", RZ_REG_TYPE_ANY));
	mu_assert_notnull(bv, "get bv");
	mu_assert_eq(rz_bv_len(bv), 1, "bv len");
	mu_assert_eq(rz_bv_to_ut64(bv), 0x1, "bv value");
	rz_bv_free(bv);

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_set_bv(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	rz_reg_set_profile_string(reg,
		"gpr	eax .32 0 0\n"
		"gpr	ax	.16	0	0\n"
		"gpr	ah	.8	1	0\n"
		"gpr	al	.8	0	0\n"
		"gpr	ebx	.32	4	0\n"
		"gpr	bx	.16	4	0\n"
		"gpr	bh	.8	5	0\n"
		"gpr	bl	.8	4	0\n"
		"gpr	cf	.1	8	0\n"
		"gpr	zf	.1	8.1	0\n"
		"fpu	f	.8	4	0");

	RzRegArena *gpr = reg->regset[RZ_REG_TYPE_GPR].arena;
	RzRegArena *fpu = reg->regset[RZ_REG_TYPE_FPU].arena;

	const ut8 expect_zero[9] = { 0 };
	mu_assert_eq(gpr->size, 9, "gpr size");
	mu_assert_memeq(gpr->bytes, expect_zero, 8, "gpr init");
	mu_assert_eq(fpu->size, 5, "fpu size");
	mu_assert_memeq(fpu->bytes, expect_zero, 5, "fpu init");

	RzBitVector *bv = rz_bv_new_from_ut64(32, 0x12345678);
	bool succ = rz_reg_set_bv(reg, rz_reg_get(reg, "eax", RZ_REG_TYPE_ANY), bv);
	rz_bv_free(bv);
	mu_assert_true(succ, "set");
	const ut8 expect0_gpr[9] = { 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00 };
	mu_assert_memeq(gpr->bytes, expect0_gpr, 9, "gpr set");
	mu_assert_memeq(fpu->bytes, expect_zero, 5, "fpu untouched");

	bv = rz_bv_new_from_ut64(8, 0xff);
	succ = rz_reg_set_bv(reg, rz_reg_get(reg, "f", RZ_REG_TYPE_ANY), bv);
	rz_bv_free(bv);
	mu_assert_true(succ, "set");
	const ut8 expect1_fpu[5] = { 0x00, 0x00, 0x00, 0x00, 0xff };
	mu_assert_memeq(gpr->bytes, expect0_gpr, 9, "gpr untouched");
	mu_assert_memeq(fpu->bytes, expect1_fpu, 5, "fpu set");

	bv = rz_bv_new_from_ut64(32, 0x9abcdef0);
	succ = rz_reg_set_bv(reg, rz_reg_get(reg, "ebx", RZ_REG_TYPE_ANY), bv);
	rz_bv_free(bv);
	mu_assert_true(succ, "set");
	const ut8 expect2_gpr[9] = { 0x78, 0x56, 0x34, 0x12, 0xf0, 0xde, 0xbc, 0x9a, 0x00 };
	mu_assert_memeq(gpr->bytes, expect2_gpr, 9, "gpr set");
	mu_assert_memeq(fpu->bytes, expect1_fpu, 5, "fpu untouched");

	bv = rz_bv_new_from_ut64(8, 0x42);
	succ = rz_reg_set_bv(reg, rz_reg_get(reg, "bh", RZ_REG_TYPE_ANY), bv);
	rz_bv_free(bv);
	mu_assert_true(succ, "set");
	const ut8 expect3_gpr[9] = { 0x78, 0x56, 0x34, 0x12, 0xf0, 0x42, 0xbc, 0x9a, 0x00 };
	mu_assert_memeq(gpr->bytes, expect3_gpr, 9, "gpr set");
	mu_assert_memeq(fpu->bytes, expect1_fpu, 5, "fpu untouched");

	bv = rz_bv_new_from_ut64(1, 1);
	succ = rz_reg_set_bv(reg, rz_reg_get(reg, "cf", RZ_REG_TYPE_ANY), bv);
	rz_bv_free(bv);
	mu_assert_true(succ, "set");
	const ut8 expect4_gpr[9] = { 0x78, 0x56, 0x34, 0x12, 0xf0, 0x42, 0xbc, 0x9a, 0x01 };
	mu_assert_memeq(gpr->bytes, expect4_gpr, 9, "gpr set");
	mu_assert_memeq(fpu->bytes, expect1_fpu, 5, "fpu untouched");

	bv = rz_bv_new_from_ut64(1, 1);
	succ = rz_reg_set_bv(reg, rz_reg_get(reg, "zf", RZ_REG_TYPE_ANY), bv);
	rz_bv_free(bv);
	mu_assert_true(succ, "set");
	const ut8 expect5_gpr[9] = { 0x78, 0x56, 0x34, 0x12, 0xf0, 0x42, 0xbc, 0x9a, 0x03 };
	mu_assert_memeq(gpr->bytes, expect5_gpr, 9, "gpr set");
	mu_assert_memeq(fpu->bytes, expect1_fpu, 5, "fpu untouched");

	rz_reg_free(reg);
	mu_end;
}

bool test_rz_reg_profile_to_cc(void) {
	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "rz_reg_new () failed");

	// More than four argument registers must all appear in the derived cc.
	rz_reg_set_profile_string(reg,
		"=R0 r0\n"
		"=A0 r0\n"
		"=A1 r1\n"
		"=A2 r2\n"
		"=A3 r3\n"
		"=A4 r4\n"
		"=A5 r5\n"
		"gpr r0 .32 0 0\n"
		"gpr r1 .32 4 0\n"
		"gpr r2 .32 8 0\n"
		"gpr r3 .32 12 0\n"
		"gpr r4 .32 16 0\n"
		"gpr r5 .32 20 0\n");
	char *cc = rz_reg_profile_to_cc(reg);
	mu_assert_streq_free(cc, "r0 reg(r0, r1, r2, r3, r4, r5)", "six argument registers");

	// Four argument registers, the classic case, is unchanged.
	rz_reg_set_profile_string(reg,
		"=R0 a\n"
		"=A0 a\n"
		"=A1 b\n"
		"=A2 c\n"
		"=A3 d\n"
		"gpr a .32 0 0\n"
		"gpr b .32 4 0\n"
		"gpr c .32 8 0\n"
		"gpr d .32 12 0\n");
	cc = rz_reg_profile_to_cc(reg);
	mu_assert_streq_free(cc, "a reg(a, b, c, d)", "four argument registers");

	// The argument list stops at the first undefined role and the return
	// register falls back to A0 when R0 is absent.
	rz_reg_set_profile_string(reg,
		"=A0 a\n"
		"=A1 b\n"
		"gpr a .32 0 0\n"
		"gpr b .32 4 0\n");
	cc = rz_reg_profile_to_cc(reg);
	mu_assert_streq_free(cc, "a reg(a, b)", "two args, return falls back to A0");

	// A0 alone is a valid single-argument convention.
	rz_reg_set_profile_string(reg,
		"=A0 a\n"
		"gpr a .32 0 0\n");
	cc = rz_reg_profile_to_cc(reg);
	mu_assert_streq_free(cc, "a reg(a)", "single argument register");

	// Without any argument register there is no convention to derive.
	rz_reg_set_profile_string(reg,
		"=PC pc\n"
		"gpr pc .32 0 0\n");
	cc = rz_reg_profile_to_cc(reg);
	mu_assert_null(cc, "no argument register yields no cc");

	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_profile_cleanup(void) {
	rz_reg_free(NULL);
	RzReg *reg = rz_reg_new();
	mu_assert_notnull(reg, "create register state");
	mu_assert_true(rz_reg_set_profile_string(reg, ""), "load an empty profile");
	for (size_t i = 0; i < RZ_REG_TYPE_LAST; i++) {
		mu_assert_null(reg->regset[i].regs, "empty profiles need no register lists");
		mu_assert_notnull(reg->regset[i].pool, "profile replacement preserves arena pools");
	}
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr pc .32 0 0\n"), "load register definitions");
	mu_assert_true(rz_reg_setv(reg, "pc", 42), "write a register after an empty profile");
	mu_assert_eq(rz_reg_getv(reg, "pc"), 42, "read a register after an empty profile");
	mu_assert_false(rz_reg_set_profile_string(reg, "invalid pc .32 0 0\n"),
		"reject invalid register type");
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr pc .32 0 0 # inline comment\n"),
		"load register definitions after parse failure");
	mu_assert_notnull(rz_reg_get(reg, "pc", RZ_REG_TYPE_GPR), "register definition exists");
	mu_assert_true(rz_reg_set_profile_string(reg, "gpr sp .32 0 0\n"), "replace register definitions");
	const RzList *items = rz_reg_get_list(reg, RZ_REG_TYPE_GPR);
	mu_assert_eq(rz_list_length(items), 1, "replacement removes the old register item");
	RzRegItem *item = rz_list_first_val(items);
	mu_assert_notnull(item, "replacement register exists");
	mu_assert_streq(item->name, "sp", "only the replacement register remains");
	mu_assert_false(rz_reg_set_profile_string(reg, "invalid pc .32 0 0\n"),
		"reject another invalid profile");
	mu_assert_null(reg->regset[RZ_REG_TYPE_GPR].regs, "final cleanup releases the register list");
	mu_assert_null(reg->allregs, "cleanup drops the register index");
	rz_reg_free(reg);
	mu_end;
}

static bool test_rz_reg_value_fastpaths(void) {
	const char *profile =
		"gpr r8  .8  0 0\n"
		"gpr r16 .16 1 0\n"
		"gpr r32 .32 4 0\n"
		"gpr r64 .64 8 0\n"
		"gpr r12 .12 16 0\n"
		"gpr r24 .24 20 0\n"
		"flg cf  .1  .185 0\n"
		"gpr unaligned .8 .187 0\n";
	for (int be = 0; be < 2; be++) {
		RzReg *reg = rz_reg_new();
		mu_assert_notnull(reg, "rz_reg_new");
		reg->big_endian = (bool)be;
		mu_assert_true(rz_reg_set_profile_string(reg, profile), "set profile");

		RzRegItem *i8 = rz_reg_get(reg, "r8", -1);
		RzRegItem *i16 = rz_reg_get(reg, "r16", -1);
		RzRegItem *i32 = rz_reg_get(reg, "r32", -1);
		RzRegItem *i64 = rz_reg_get(reg, "r64", -1);
		RzRegItem *i12 = rz_reg_get(reg, "r12", -1);
		RzRegItem *i24 = rz_reg_get(reg, "r24", -1);
		RzRegItem *icf = rz_reg_get(reg, "cf", -1);
		RzRegItem *iunaligned = rz_reg_get(reg, "unaligned", -1);

		mu_assert_true(rz_reg_set_value(reg, i8, 0xab), "set r8");
		mu_assert_true(rz_reg_set_value(reg, i16, 0x1234), "set r16");
		mu_assert_true(rz_reg_set_value(reg, i32, 0x89abcdef), "set r32");
		mu_assert_true(rz_reg_set_value(reg, i64, 0x0123456789abcdefULL), "set r64");
		if (!be) {
			// Pre-populate upper nibble of r12's trailing byte to verify partial-byte write preservation.
			reg->regset[i12->arena].arena->bytes[17] = 0xa0;
		}
		mu_assert_true(rz_reg_set_value(reg, i12, 0xfff5), "set r12");
		mu_assert_true(rz_reg_set_value(reg, i24, 0xabcdef), "set r24");
		mu_assert_true(rz_reg_set_value(reg, icf, 1), "set cf=1");

		mu_assert_eq(rz_reg_get_value(reg, i8), 0xab, "get r8");
		mu_assert_eq(rz_reg_get_value(reg, i16), 0x1234, "get r16");
		mu_assert_eq(rz_reg_get_value(reg, i32), 0x89abcdef, "get r32");
		mu_assert_eq(rz_reg_get_value(reg, i64), 0x0123456789abcdefULL, "get r64");
		mu_assert_eq(rz_reg_get_value(reg, i24), 0xabcdef, "get r24");
		if (!be) {
			mu_assert_eq(rz_reg_get_value(reg, i12), 0xff5, "get r12 masked LE");
			mu_assert_eq(reg->regset[i12->arena].arena->bytes[17], 0xaf, "LE r12 preserves upper nibble");
		}
		mu_assert_eq(rz_reg_get_value(reg, icf), 1, "get cf=1");

		// Value 2 truncated to 1 bit must clear the flag (matching rz_bv_new_from_ut64)
		mu_assert_true(rz_reg_set_value(reg, icf, 2), "set cf=2");
		mu_assert_eq(rz_reg_get_value(reg, icf), 0, "get cf=0 after 1-bit truncation");

		// Error paths: item->size <= 0 and non-byte-aligned multi-bit register write
		RzRegItem bad_zero = *i8;
		bad_zero.size = 0;
		mu_assert_eq(rz_reg_get_value(reg, &bad_zero), 0, "get item->size==0 returns 0");
		mu_assert_false(rz_reg_set_value(reg, &bad_zero, 1), "set item->size==0 fails");
		mu_assert_false(rz_reg_set_value(reg, iunaligned, 0x55), "set non-byte-aligned multi-bit fails");

		// Invalid arena indices and undersized arena bounds must fail without OOB fallback
		RzRegItem bad_arena = *i32;
		bad_arena.arena = -1;
		mu_assert_eq(rz_reg_get_value(reg, &bad_arena), 0, "get negative arena returns 0");
		mu_assert_false(rz_reg_set_value(reg, &bad_arena, 1), "set negative arena fails");
		bad_arena.arena = RZ_REG_TYPE_LAST;
		mu_assert_eq(rz_reg_get_value(reg, &bad_arena), 0, "get out-of-range arena returns 0");
		mu_assert_false(rz_reg_set_value(reg, &bad_arena, 1), "set out-of-range arena fails");

		RzRegItem oob_small = *i64;
		oob_small.offset = (reg->regset[i64->arena].arena->size - 4) * 8;
		mu_assert_eq(rz_reg_get_value(reg, &oob_small), 0, "get undersized 64-bit reg returns 0");
		mu_assert_false(rz_reg_set_value(reg, &oob_small, 0xdeadbeef), "set undersized 64-bit reg fails");

		RzRegItem oob_wide = *i64;
		oob_wide.size = 128;
		oob_wide.offset = (reg->regset[i64->arena].arena->size - 8) * 8;
		mu_assert_eq(rz_reg_get_value(reg, &oob_wide), 0, "get undersized 128-bit reg returns 0");
		mu_assert_false(rz_reg_set_value(reg, &oob_wide, 0xdeadbeef), "set undersized 128-bit reg fails");

		RzRegItem oob_flag = *icf;
		oob_flag.offset = reg->regset[icf->arena].arena->size * 8 + 1;
		mu_assert_eq(rz_reg_get_value(reg, &oob_flag), 0, "get undersized flag returns 0");
		mu_assert_false(rz_reg_set_value(reg, &oob_flag, 1), "set undersized flag fails");

		RzRegArena *saved_arena = reg->regset[i32->arena].arena;
		reg->regset[i32->arena].arena = NULL;
		mu_assert_eq(rz_reg_get_value(reg, i32), 0, "get with NULL arena returns 0");
		mu_assert_false(rz_reg_set_value(reg, i32, 0x1234), "set with NULL arena fails");
		reg->regset[i32->arena].arena = saved_arena;

		// Compare against rz_reg_get_bv() for parity
		RzBitVector *bv64 = rz_reg_get_bv(reg, i64);
		mu_assert_eq(rz_bv_to_ut64(bv64), 0x0123456789abcdefULL, "bv parity r64");
		rz_bv_free(bv64);
		RzBitVector *bv12 = rz_reg_get_bv(reg, i12);
		mu_assert_eq(rz_reg_get_value(reg, i12), rz_bv_to_ut64(bv12), "bv parity r12");
		rz_bv_free(bv12);

		rz_reg_free(reg);
	}
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_reg_set_profile_string);
	mu_run_test(test_rz_reg_set_profile_string_fields);
	mu_run_test(test_rz_reg_profile_comments);
	mu_run_test(test_rz_reg_get_value_gpr);
	mu_run_test(test_rz_reg_get_value_flag);
	mu_run_test(test_rz_reg_get);
	mu_run_test(test_rz_reg_get_by_role);
	mu_run_test(test_rz_reg_get_list);
	mu_run_test(test_rz_reg_get_bv);
	mu_run_test(test_rz_reg_set_bv);
	mu_run_test(test_rz_reg_profile_to_cc);
	mu_run_test(test_rz_reg_profile_cleanup);
	mu_run_test(test_rz_reg_value_fastpaths);
	return tests_passed != tests_run;
}

mu_main(all_tests)
