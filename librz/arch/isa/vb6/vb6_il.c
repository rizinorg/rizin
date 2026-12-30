// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "vb6_il.h"
#include <rz_il/rz_il_opbuilder_begin.h>

#define VB6_ADDR_SIZE     32
#define VB6_SLOT_BYTES    4
#define VB6_SWITCH_MAX_IL 64
#define VB6_FREE_MAX_IL   32

#define VB6_VT_EMPTY    0
#define VB6_VT_NULL     1
#define VB6_VT_I2       2
#define VB6_VT_I4       3
#define VB6_VT_R4       4
#define VB6_VT_R8       5
#define VB6_VT_CY       6
#define VB6_VT_DATE     7
#define VB6_VT_BSTR     8
#define VB6_VT_DISPATCH 9
#define VB6_VT_ERROR    10
#define VB6_VT_BOOL     11
#define VB6_VT_UNKNOWN  13
#define VB6_VT_UI1      17

#define VB6_DISP_E_PARAMNOTFOUND 0x80020004U

static const char *vb6_registers[] = {
	"esp",
	"ebp",
	"pr",
	"eax",
	"st0",
	"st1",
	"st2",
	"st3",
	"st4",
	"st5",
	"st6",
	"st7",
	NULL
};

RZ_IPI RZ_OWN RzAnalysisILConfig *vb6_il_config(RZ_BORROW RZ_NONNULL RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, NULL);
	RzAnalysisILConfig *cfg = rz_analysis_il_config_new(VB6_ADDR_SIZE, false, VB6_ADDR_SIZE);
	if (!cfg) {
		return NULL;
	}
	cfg->reg_bindings = vb6_registers;
	return cfg;
}

static RZ_OWN RzILOpBitVector *frame_addr(ut64 raw_off) {
	return ADD(VARG("ebp"), S32((st16)raw_off));
}

static RZ_OWN RzILOpBitVector *member_addr(ut64 raw_off) {
	return ADD(VARG("pr"), U32((ut16)raw_off));
}

static RZ_OWN RzILOpBitVector *fmem_addr(ut64 frame_off, ut64 mem_off) {
	return ADD(LOADW(32, frame_addr(frame_off)), U32((ut16)mem_off));
}

typedef enum {
	VB6_ADDR_FRAME = 0,
	VB6_ADDR_INDIRECT,
	VB6_ADDR_MEMBER,
	VB6_ADDR_FMEM,
	VB6_ADDR_IMPAD,
} Vb6AddrMode;

static RZ_OWN RzILOpBitVector *resolve_addr(Vb6AddrMode mode, RZ_NONNULL const Vb6Instruction *insn) {
	switch (mode) {
	case VB6_ADDR_FRAME:
		return frame_addr(insn->args[0]);
	case VB6_ADDR_INDIRECT:
		return LOADW(32, frame_addr(insn->args[0]));
	case VB6_ADDR_MEMBER:
		return member_addr(insn->args[0]);
	case VB6_ADDR_FMEM:
		return fmem_addr(insn->args[0], insn->args[1]);
	case VB6_ADDR_IMPAD:
		return insn->ptr != UT64_MAX ? U32((ut32)insn->ptr) : NULL;
	}
	return NULL;
}

static RZ_OWN RzILOpEffect *push32(RZ_OWN RzILOpBitVector *val) {
	return SEQ2(
		SETG("esp", SUB(VARG("esp"), U32(VB6_SLOT_BYTES))),
		STOREW(VARG("esp"), val));
}

static RZ_OWN RzILOpEffect *push64(RZ_OWN RzILOpBitVector *val) {
	return SEQ2(
		SETG("esp", SUB(VARG("esp"), U32(VB6_SLOT_BYTES * 2))),
		STOREW(VARG("esp"), val));
}

static RZ_OWN RzILOpEffect *pop_store(RZ_OWN RzILOpBitVector *addr, ut32 width) {
	if (width == 64) {
		return SEQ3(
			SETL("v", LOADW(64, VARG("esp"))),
			SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES * 2))),
			STOREW(addr, VARL("v")));
	}
	RzILOpEffect *st = width == 8
		? STORE(addr, UNSIGNED(8, VARL("v")))
		: STOREW(addr, width == 16 ? UNSIGNED(16, VARL("v")) : VARL("v"));
	return SEQ3(
		SETL("v", LOADW(32, VARG("esp"))),
		SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
		st);
}

static RZ_OWN RzILOpEffect *load_push(RZ_OWN RzILOpBitVector *addr, ut32 width, bool sign_ext) {
	if (width == 64) {
		return push64(LOADW(64, addr));
	}
	RzILOpBitVector *val;
	if (width == 8) {
		val = UNSIGNED(32, LOAD(addr));
	} else if (width == 16) {
		RzILOpBitVector *w = LOADW(16, addr);
		val = sign_ext ? SIGNED(32, w) : UNSIGNED(32, w);
	} else {
		val = LOADW(32, addr);
	}
	return push32(val);
}

static RZ_OWN RzILOpEffect *fpu_push(RZ_OWN RzILOpBitVector *val64) {
	return SEQ8(
		SETG("st7", VARG("st6")),
		SETG("st6", VARG("st5")),
		SETG("st5", VARG("st4")),
		SETG("st4", VARG("st3")),
		SETG("st3", VARG("st2")),
		SETG("st2", VARG("st1")),
		SETG("st1", VARG("st0")),
		SETG("st0", val64));
}

static RZ_OWN RzILOpEffect *fpu_pop(void) {
	return SEQ8(
		SETG("st0", VARG("st1")),
		SETG("st1", VARG("st2")),
		SETG("st2", VARG("st3")),
		SETG("st3", VARG("st4")),
		SETG("st4", VARG("st5")),
		SETG("st5", VARG("st6")),
		SETG("st6", VARG("st7")),
		SETG("st7", U64(0)));
}

static RZ_OWN RzILOpEffect *fpu_pop2(void) {
	return SEQ8(
		SETG("st0", VARG("st2")),
		SETG("st1", VARG("st3")),
		SETG("st2", VARG("st4")),
		SETG("st3", VARG("st5")),
		SETG("st4", VARG("st6")),
		SETG("st5", VARG("st7")),
		SETG("st6", U64(0)),
		SETG("st7", U64(0)));
}

static RZ_OWN RzILOpEffect *fpu_load_push(RZ_OWN RzILOpBitVector *addr, ut32 width) {
	RzILOpBitVector *val = width == 32
		? F2BV(FCONVERT(RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE, FLOATV32(LOADW(32, addr))))
		: LOADW(64, addr);
	return fpu_push(val);
}

static RZ_OWN RzILOpEffect *fpu_pop_store(RZ_OWN RzILOpBitVector *addr, ut32 width) {
	RzILOpBitVector *val = width == 32
		? F2BV(FCONVERT(RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE, FLOATV64(VARG("st0"))))
		: VARG("st0");
	return SEQ2(STOREW(addr, val), fpu_pop());
}

static RZ_OWN RzILOpBitVector *vb6_bool(RZ_OWN RzILOpBool *cond) {
	return ITE(cond, U32(UT32_MAX), U32(0));
}

typedef enum {
	VB6_BIN_ADD,
	VB6_BIN_SUB,
	VB6_BIN_MUL,
	VB6_BIN_DIV,
	VB6_BIN_MOD,
	VB6_BIN_AND,
	VB6_BIN_OR,
	VB6_BIN_XOR,
	VB6_BIN_EQV,
	VB6_BIN_IMP,
} Vb6BinOp;

static RZ_OWN RzILOpEffect *lift_binop(Vb6BinOp kind, ut32 width, bool is_signed) {
	if (width == 64) {
		RzILOpBitVector *res = kind == VB6_BIN_ADD
			? ADD(VARL("lhs"), VARL("rhs"))
			: SUB(VARL("lhs"), VARL("rhs"));
		return SEQ4(
			SETL("rhs", LOADW(64, VARG("esp"))),
			SETL("lhs", LOADW(64, ADD(VARG("esp"), U32(VB6_SLOT_BYTES * 2)))),
			SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES * 2))),
			STOREW(VARG("esp"), res));
	}
	RzILOpBitVector *lhs = width == 32 ? VARL("lhs") : UNSIGNED(width, VARL("lhs"));
	RzILOpBitVector *rhs = width == 32 ? VARL("rhs") : UNSIGNED(width, VARL("rhs"));
	RzILOpBitVector *res = NULL;
	switch (kind) {
	case VB6_BIN_ADD:
		res = ADD(lhs, rhs);
		break;
	case VB6_BIN_SUB:
		res = SUB(lhs, rhs);
		break;
	case VB6_BIN_MUL:
		res = MUL(lhs, rhs);
		break;
	case VB6_BIN_DIV:
		res = is_signed ? SDIV(lhs, rhs) : DIV(lhs, rhs);
		break;
	case VB6_BIN_MOD:
		res = is_signed ? SMOD(lhs, rhs) : MOD(lhs, rhs);
		break;
	case VB6_BIN_AND:
		res = LOGAND(lhs, rhs);
		break;
	case VB6_BIN_OR:
		res = LOGOR(lhs, rhs);
		break;
	case VB6_BIN_XOR:
		res = LOGXOR(lhs, rhs);
		break;
	case VB6_BIN_EQV:
		res = LOGNOT(LOGXOR(lhs, rhs));
		break;
	case VB6_BIN_IMP:
		res = LOGOR(LOGNOT(lhs), rhs);
		break;
	}
	if (width < 32) {
		res = is_signed ? SIGNED(32, res) : UNSIGNED(32, res);
	}
	return SEQ4(
		SETL("rhs", LOADW(32, VARG("esp"))),
		SETL("lhs", LOADW(32, ADD(VARG("esp"), U32(VB6_SLOT_BYTES)))),
		SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
		STOREW(VARG("esp"), res));
}

static RZ_OWN RzILOpEffect *lift_fpu_binop(Vb6BinOp kind) {
	RzILOpFloat *lhs = FLOATV64(VARG("st1"));
	RzILOpFloat *rhs = FLOATV64(VARG("st0"));
	RzILOpFloat *res = NULL;
	switch (kind) {
	case VB6_BIN_ADD:
		res = FADD(RZ_FLOAT_RMODE_RNE, lhs, rhs);
		break;
	case VB6_BIN_SUB:
		res = FSUB(RZ_FLOAT_RMODE_RNE, lhs, rhs);
		break;
	case VB6_BIN_MUL:
		res = FMUL(RZ_FLOAT_RMODE_RNE, lhs, rhs);
		break;
	default:
		res = FDIV(RZ_FLOAT_RMODE_RNE, lhs, rhs);
		break;
	}
	return SEQ3(
		SETL("r", F2BV(res)),
		fpu_pop(),
		SETG("st0", VARL("r")));
}

typedef enum {
	VB6_CMP_EQ,
	VB6_CMP_NE,
	VB6_CMP_LT,
	VB6_CMP_LE,
	VB6_CMP_GT,
	VB6_CMP_GE,
} Vb6CmpOp;

static RZ_OWN RzILOpEffect *lift_cmp(Vb6CmpOp kind, ut32 width, bool is_signed) {
	RzILOpBitVector *lhs = width >= 32 ? VARL("lhs") : UNSIGNED(width, VARL("lhs"));
	RzILOpBitVector *rhs = width >= 32 ? VARL("rhs") : UNSIGNED(width, VARL("rhs"));
	RzILOpBool *cond = NULL;
	switch (kind) {
	case VB6_CMP_EQ:
		cond = EQ(lhs, rhs);
		break;
	case VB6_CMP_NE:
		cond = NE(lhs, rhs);
		break;
	case VB6_CMP_LT:
		cond = is_signed ? SLT(lhs, rhs) : ULT(lhs, rhs);
		break;
	case VB6_CMP_LE:
		cond = is_signed ? SLE(lhs, rhs) : ULE(lhs, rhs);
		break;
	case VB6_CMP_GT:
		cond = is_signed ? SGT(lhs, rhs) : UGT(lhs, rhs);
		break;
	case VB6_CMP_GE:
		cond = is_signed ? SGE(lhs, rhs) : UGE(lhs, rhs);
		break;
	}
	if (width == 64) {
		return SEQ4(
			SETL("rhs", LOADW(64, VARG("esp"))),
			SETL("lhs", LOADW(64, ADD(VARG("esp"), U32(VB6_SLOT_BYTES * 2)))),
			SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES * 3))),
			STOREW(VARG("esp"), vb6_bool(cond)));
	}
	return SEQ4(
		SETL("rhs", LOADW(32, VARG("esp"))),
		SETL("lhs", LOADW(32, ADD(VARG("esp"), U32(VB6_SLOT_BYTES)))),
		SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
		STOREW(VARG("esp"), vb6_bool(cond)));
}

static RZ_OWN RzILOpEffect *lift_fpu_cmp(Vb6CmpOp kind) {
	RzILOpFloat *lhs = FLOATV64(VARG("st1"));
	RzILOpFloat *rhs = FLOATV64(VARG("st0"));
	RzILOpBool *cond = NULL;
	switch (kind) {
	case VB6_CMP_EQ:
		cond = FEQ(lhs, rhs);
		break;
	case VB6_CMP_NE:
		cond = FNE(lhs, rhs);
		break;
	case VB6_CMP_LT:
		cond = FLT(lhs, rhs);
		break;
	case VB6_CMP_LE:
		cond = FLE(lhs, rhs);
		break;
	case VB6_CMP_GT:
		cond = FGT(lhs, rhs);
		break;
	case VB6_CMP_GE:
		cond = FGE(lhs, rhs);
		break;
	}
	return SEQ3(
		SETL("c", vb6_bool(cond)),
		fpu_pop2(),
		push32(VARL("c")));
}

static RZ_OWN RzILOpEffect *lift_between(ut32 width, bool is_signed) {
	RzILOpBitVector *x1 = width == 32 ? VARL("x") : UNSIGNED(width, VARL("x"));
	RzILOpBitVector *x2 = width == 32 ? VARL("x") : UNSIGNED(width, VARL("x"));
	RzILOpBitVector *lo = width == 32 ? VARL("lo") : UNSIGNED(width, VARL("lo"));
	RzILOpBitVector *hi = width == 32 ? VARL("hi") : UNSIGNED(width, VARL("hi"));
	RzILOpBool *cond = is_signed
		? AND(SLE(lo, x1), SLE(x2, hi))
		: AND(ULE(lo, x1), ULE(x2, hi));
	return SEQ5(
		SETL("hi", LOADW(32, VARG("esp"))),
		SETL("lo", LOADW(32, ADD(VARG("esp"), U32(VB6_SLOT_BYTES)))),
		SETL("x", LOADW(32, ADD(VARG("esp"), U32(VB6_SLOT_BYTES * 2)))),
		SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES * 2))),
		STOREW(VARG("esp"), vb6_bool(cond)));
}

static RZ_OWN RzILOpEffect *lift_switch(RZ_NONNULL const Vb6Instruction *insn, ut64 addr, bool is_gosub) {
	ut32 limit = RZ_MIN(insn->count, VB6_SWITCH_MAX_IL);
	RzILOpEffect *chain = NOP();
	for (int i = (int)limit - 1; i >= 0; i--) {
		ut64 target = vb6_branch_target(insn, 'L', rz_read_le16(insn->list + sizeof(ut16) * i));
		if (target == UT64_MAX) {
			continue;
		}
		RzILOpEffect *hit = is_gosub
			? SEQ3(
				  SETG("esp", SUB(VARG("esp"), U32(VB6_SLOT_BYTES))),
				  STOREW(VARG("esp"), U32((ut32)(addr + insn->size))),
				  JMP(U32((ut32)target)))
			: JMP(U32((ut32)target));
		chain = BRANCH(EQ(VARL("sel"), U32((ut32)(i + 1))), hit, chain);
	}
	return SEQ3(
		SETL("sel", LOADW(32, VARG("esp"))),
		SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
		chain);
}

static RZ_OWN RzILOpEffect *lift_free_list(RZ_NONNULL const Vb6Instruction *insn, bool is_var) {
	ut32 limit = RZ_MIN(insn->count, VB6_FREE_MAX_IL);
	if (!limit) {
		return NOP();
	}
	RzILOpEffect *eff = NULL;
	for (ut32 i = 0; i < limit; i++) {
		ut16 off = rz_read_le16(insn->list + sizeof(ut16) * i);
		RzILOpEffect *step = is_var
			? SEQ2(
				  STOREW(frame_addr(off), U64(0)),
				  STOREW(ADD(frame_addr(off), U32(8)), U64(0)))
			: STOREW(frame_addr(off), U32(0));
		eff = eff ? SEQ2(eff, step) : step;
	}
	return eff;
}

static RZ_OWN RzILOpEffect *lift_vcall(RZ_NONNULL const Vb6Instruction *insn, ut64 addr, bool is_this) {
	RzILOpBitVector *obj = is_this
		? LOADW(32, ADD(VARG("ebp"), U32(8)))
		: VARG("pr");
	RzILOpBitVector *tgt = LOADW(32, ADD(LOADW(32, obj), U32((ut16)insn->args[0])));
	return SEQ4(
		SETL("tgt", tgt),
		SETG("esp", SUB(VARG("esp"), U32(VB6_SLOT_BYTES))),
		STOREW(VARG("esp"), U32((ut32)(addr + insn->size))),
		JMP(VARL("tgt")));
}

static RZ_OWN RzILOpEffect *lift_lit_var(RZ_NONNULL const Vb6Instruction *insn, ut8 vt, ut8 width, bool flag) {
	ut64 payload = 0;
	if (width == 1) {
		payload = (ut8)insn->args[1];
	} else if (width == 2) {
		payload = (ut16)insn->args[1];
	} else if (width == 4) {
		payload = (ut32)insn->args[1];
	} else if (width == 8) {
		payload = insn->args[1];
	} else if (vt == VB6_VT_BSTR) {
		payload = insn->ptr != UT64_MAX ? (ut32)insn->ptr : 0;
	} else if (vt == VB6_VT_ERROR) {
		payload = VB6_DISP_E_PARAMNOTFOUND;
	} else if (vt == VB6_VT_BOOL && flag) {
		payload = UT16_MAX;
	}
	return SEQ4(
		SETL("a", frame_addr(insn->args[0])),
		STOREW(VARL("a"), U64(vt)),
		STOREW(ADD(VARL("a"), U32(8)), U64(payload)),
		push32(VARL("a")));
}

static RZ_OWN RzILOpEffect *lift_cvar(RZ_NONNULL const Vb6Instruction *insn, ut8 vt_const, ut8 width, bool dynamic_vt) {
	ut64 vt = dynamic_vt ? (ut16)insn->args[1] : vt_const;
	if (width == 64) {
		return SEQ6(
			SETL("v", LOADW(64, VARG("esp"))),
			SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
			SETL("a", frame_addr(insn->args[0])),
			STOREW(VARL("a"), U64(vt)),
			STOREW(ADD(VARL("a"), U32(8)), VARL("v")),
			STOREW(VARG("esp"), VARL("a")));
	}
	RzILOpBitVector *payload = width == 32
		? UNSIGNED(64, VARL("v"))
		: UNSIGNED(64, UNSIGNED(width, VARL("v")));
	return SEQ5(
		SETL("v", LOADW(32, VARG("esp"))),
		SETL("a", frame_addr(insn->args[0])),
		STOREW(VARL("a"), U64(vt)),
		STOREW(ADD(VARL("a"), U32(8)), payload),
		STOREW(VARG("esp"), VARL("a")));
}

static RZ_OWN RzILOpEffect *lift_fst_var(ut64 frame_off, bool pop, bool zero_src) {
	RzILOpEffect *copy = SEQ4(
		SETL("lo", LOADW(64, VARL("src"))),
		SETL("hi", LOADW(64, ADD(VARL("src"), U32(8)))),
		STOREW(VARL("dst"), VARL("lo")),
		STOREW(ADD(VARL("dst"), U32(8)), VARL("hi")));
	if (zero_src) {
		copy = SEQ2(copy, STOREW(VARL("src"), U16(0)));
	}
	if (pop) {
		return SEQ4(
			SETL("src", LOADW(32, VARG("esp"))),
			SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
			SETL("dst", frame_addr(frame_off)),
			copy);
	}
	return SEQ3(
		SETL("src", LOADW(32, VARG("esp"))),
		SETL("dst", frame_addr(frame_off)),
		copy);
}

static RZ_OWN RzILOpEffect *lift_pop_tmp_ld_ad(ut64 frame_off, ut32 width) {
	if (width == 64) {
		return SEQ5(
			SETL("v", LOADW(64, VARG("esp"))),
			SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
			SETL("a", frame_addr(frame_off)),
			STOREW(VARL("a"), VARL("v")),
			STOREW(VARG("esp"), VARL("a")));
	}
	RzILOpEffect *st = width == 8
		? STORE(VARL("a"), UNSIGNED(8, VARL("v")))
		: STOREW(VARL("a"), width == 16 ? UNSIGNED(16, VARL("v")) : VARL("v"));
	return SEQ4(
		SETL("v", LOADW(32, VARG("esp"))),
		SETL("a", frame_addr(frame_off)),
		st,
		STOREW(VARG("esp"), VARL("a")));
}

typedef enum {
	VB6_FPCONV_I2F = 0,
	VB6_FPCONV_F2SINT,
	VB6_FPCONV_F2UINT,
	VB6_FPCONV_F2BOOL,
} Vb6FpConvOp;

static RZ_OWN RzILOpEffect *lift_fpu_conv(Vb6FpConvOp kind, ut32 width) {
	switch (kind) {
	case VB6_FPCONV_I2F: {
		RzILOpBitVector *src = width == 16 ? UNSIGNED(16, VARL("v")) : VARL("v");
		return SEQ3(
			SETL("v", LOADW(32, VARG("esp"))),
			SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
			fpu_push(F2BV(SINT2F(RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE, src))));
	}
	case VB6_FPCONV_F2SINT: {
		RzILOpBitVector *iv = F2SINT(width, RZ_FLOAT_RMODE_RNE, FLOATV64(VARG("st0")));
		if (width < 32) {
			iv = SIGNED(32, iv);
		}
		return SEQ3(SETL("v", iv), fpu_pop(), push32(VARL("v")));
	}
	case VB6_FPCONV_F2UINT:
		return SEQ3(
			SETL("v", UNSIGNED(32, F2INT(width, RZ_FLOAT_RMODE_RNE, FLOATV64(VARG("st0"))))),
			fpu_pop(),
			push32(VARL("v")));
	case VB6_FPCONV_F2BOOL:
		return SEQ3(
			SETL("v", vb6_bool(INV(IS_FZERO(FLOATV64(VARG("st0")))))),
			fpu_pop(),
			push32(VARL("v")));
	}
	return NULL;
}

static RZ_OWN RzILOpEffect *lift_exit_proc(RZ_OWN RzILOpBitVector *ret_val) {
	return SEQ4(
		SETG("eax", ret_val),
		SETL("ret", LOADW(32, VARG("esp"))),
		SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
		JMP(VARL("ret")));
}

typedef enum {
	IL_NOP = 0,
	IL_POP_DROP,
	IL_BRANCH,
	IL_BRANCH_COND,
	IL_GOSUB,
	IL_RETURN,
	IL_SWITCH,
	IL_EXIT_HRESULT,
	IL_EXIT_RETVAL,
	IL_ZERO_RETVAL,
	IL_IMP_CALL,
	IL_VCALL,
	IL_LIT_I2_BYTE,
	IL_LIT_I2,
	IL_LIT_I4,
	IL_LIT_64,
	IL_LIT_CY4,
	IL_LIT_ZERO,
	IL_LIT_STR,
	IL_LIT_VAR,
	IL_FPU_LIT,
	IL_LOAD_RF,
	IL_LOAD,
	IL_FLD_ZERO,
	IL_LOAD_PR,
	IL_FLD_PR_THIS,
	IL_STORE,
	IL_FST_NOPOP,
	IL_FST_VAR,
	IL_FPU_LD,
	IL_FPU_ST,
	IL_FPU_POP_STK,
	IL_FFREE1,
	IL_FFREE_LIST,
	IL_POP_AD_LD4,
	IL_POP_AD_LD_VAR,
	IL_POP_TMP_LD_AD,
	IL_POP_TMP_LD_AD_VAR,
	IL_POP_TMP_LD_AD_FP,
	IL_BINOP,
	IL_FPU_BINOP,
	IL_CMP,
	IL_FPU_CMP,
	IL_BETWEEN,
	IL_UMI,
	IL_ABS,
	IL_FPU_UNOP,
	IL_NOT,
	IL_CI2I4,
	IL_TRUNC8,
	IL_CBOOL,
	IL_CVAR,
	IL_FPU_CONV,
} Vb6IlKind;

typedef struct {
	const char *name;
	ut8 kind;
	ut8 sub;
	ut8 width;
	bool flag;
} Vb6IlRule;

// Strictly sorted by ASCII strcmp order for O(log N) lookup in vb6_il_lift().
static const Vb6IlRule vb6_il_rules[] = {
	{ "AddCy", IL_BINOP, VB6_BIN_ADD, 64, true },
	{ "AddI2", IL_BINOP, VB6_BIN_ADD, 16, true },
	{ "AddI4", IL_BINOP, VB6_BIN_ADD, 32, true },
	{ "AddR4", IL_FPU_BINOP, VB6_BIN_ADD, 0, false },
	{ "AddR8", IL_FPU_BINOP, VB6_BIN_ADD, 0, false },
	{ "AddUI1", IL_BINOP, VB6_BIN_ADD, 8, false },
	{ "AndI4", IL_BINOP, VB6_BIN_AND, 32, true },
	{ "AndUI1", IL_BINOP, VB6_BIN_AND, 8, false },
	{ "BetweenI2", IL_BETWEEN, 0, 16, true },
	{ "BetweenI4", IL_BETWEEN, 0, 32, true },
	{ "BetweenUI1", IL_BETWEEN, 0, 8, false },
	{ "Branch", IL_BRANCH, 0, 0, false },
	{ "BranchF", IL_BRANCH_COND, 0, 0, true },
	{ "BranchT", IL_BRANCH_COND, 0, 0, false },
	{ "CBoolCy", IL_CBOOL, 0, 64, false },
	{ "CBoolI4", IL_CBOOL, 0, 32, false },
	{ "CBoolR4", IL_FPU_CONV, VB6_FPCONV_F2BOOL, 0, false },
	{ "CBoolUI1", IL_CBOOL, 0, 8, false },
	{ "CI2I4", IL_CI2I4, 0, 0, false },
	{ "CI2R8", IL_FPU_CONV, VB6_FPCONV_F2SINT, 16, false },
	{ "CI2UI1", IL_TRUNC8, 0, 0, false },
	{ "CI4R8", IL_FPU_CONV, VB6_FPCONV_F2SINT, 32, false },
	{ "CI4UI1", IL_TRUNC8, 0, 0, false },
	{ "CR8I2", IL_FPU_CONV, VB6_FPCONV_I2F, 16, false },
	{ "CR8I4", IL_FPU_CONV, VB6_FPCONV_I2F, 32, false },
	{ "CUI1I2", IL_TRUNC8, 0, 0, false },
	{ "CUI1I4", IL_TRUNC8, 0, 0, false },
	{ "CUI1R4", IL_FPU_CONV, VB6_FPCONV_F2UINT, 8, false },
	{ "CVarAd", IL_CVAR, VB6_VT_DISPATCH, 32, false },
	{ "CVarBoolI2", IL_CVAR, VB6_VT_BOOL, 16, false },
	{ "CVarCy", IL_CVAR, VB6_VT_CY, 64, false },
	{ "CVarErrI4", IL_CVAR, VB6_VT_ERROR, 32, false },
	{ "CVarI2", IL_CVAR, VB6_VT_I2, 16, false },
	{ "CVarI4", IL_CVAR, VB6_VT_I4, 32, false },
	{ "CVarRef", IL_CVAR, 0, 32, true },
	{ "CVarStr", IL_CVAR, VB6_VT_BSTR, 32, false },
	{ "CVarUI1", IL_CVAR, VB6_VT_UI1, 8, false },
	{ "CVarUnk", IL_CVAR, VB6_VT_UNKNOWN, 32, false },
	{ "DivR8", IL_FPU_BINOP, VB6_BIN_DIV, 0, false },
	{ "End", IL_NOP, 0, 0, false },
	{ "EqCy", IL_CMP, VB6_CMP_EQ, 64, true },
	{ "EqI2", IL_CMP, VB6_CMP_EQ, 16, true },
	{ "EqI4", IL_CMP, VB6_CMP_EQ, 32, true },
	{ "EqR4", IL_FPU_CMP, VB6_CMP_EQ, 0, false },
	{ "EqR8", IL_FPU_CMP, VB6_CMP_EQ, 0, false },
	{ "EqvI4", IL_BINOP, VB6_BIN_EQV, 32, true },
	{ "EqvUI1", IL_BINOP, VB6_BIN_EQV, 8, false },
	{ "Error", IL_POP_DROP, 0, 0, false },
	{ "ExitProc", IL_EXIT_RETVAL, 0x88, 32, false },
	{ "ExitProcHresult", IL_EXIT_HRESULT, 0, 0, false },
	{ "ExitProcI2", IL_EXIT_RETVAL, 0x86, 16, true },
	{ "ExitProcStr", IL_EXIT_RETVAL, 0x88, 32, false },
	{ "ExitProcUI1", IL_EXIT_RETVAL, 0x86, 8, false },
	{ "FFree1Ad", IL_FFREE1, 0, 0, false },
	{ "FFree1Str", IL_FFREE1, 0, 0, false },
	{ "FFree1Var", IL_FFREE1, 0, 0, true },
	{ "FFreeAd", IL_FFREE_LIST, 0, 0, false },
	{ "FFreeStr", IL_FFREE_LIST, 0, 0, false },
	{ "FFreeVar", IL_FFREE_LIST, 0, 0, true },
	{ "FLdFPR4", IL_FPU_LD, VB6_ADDR_FRAME, 32, false },
	{ "FLdFPR8", IL_FPU_LD, VB6_ADDR_FRAME, 64, false },
	{ "FLdI2", IL_LOAD, VB6_ADDR_FRAME, 16, true },
	{ "FLdPr", IL_LOAD_PR, VB6_ADDR_FRAME, 0, false },
	{ "FLdPrThis", IL_FLD_PR_THIS, 0, 0, false },
	{ "FLdR4", IL_LOAD, VB6_ADDR_FRAME, 32, false },
	{ "FLdR8", IL_LOAD, VB6_ADDR_FRAME, 64, false },
	{ "FLdRfVar", IL_LOAD_RF, VB6_ADDR_FRAME, 0, false },
	{ "FLdUI1", IL_LOAD, VB6_ADDR_FRAME, 8, false },
	{ "FLdZeroAd", IL_FLD_ZERO, 0, 0, false },
	{ "FMemLdCy", IL_LOAD, VB6_ADDR_FMEM, 64, false },
	{ "FMemLdFPR4", IL_FPU_LD, VB6_ADDR_FMEM, 32, false },
	{ "FMemLdFPR8", IL_FPU_LD, VB6_ADDR_FMEM, 64, false },
	{ "FMemLdI2", IL_LOAD, VB6_ADDR_FMEM, 16, true },
	{ "FMemLdPr", IL_LOAD_PR, VB6_ADDR_FMEM, 0, false },
	{ "FMemLdR4", IL_LOAD, VB6_ADDR_FMEM, 32, false },
	{ "FMemLdR8", IL_LOAD, VB6_ADDR_FMEM, 64, false },
	{ "FMemLdRf", IL_LOAD_RF, VB6_ADDR_FMEM, 0, false },
	{ "FMemLdUI1", IL_LOAD, VB6_ADDR_FMEM, 8, false },
	{ "FMemStAd", IL_STORE, VB6_ADDR_FMEM, 32, false },
	{ "FMemStAdFunc", IL_STORE, VB6_ADDR_FMEM, 32, false },
	{ "FMemStFPR4", IL_FPU_ST, VB6_ADDR_FMEM, 32, false },
	{ "FMemStFPR8", IL_FPU_ST, VB6_ADDR_FMEM, 64, false },
	{ "FMemStI2", IL_STORE, VB6_ADDR_FMEM, 16, false },
	{ "FMemStI4", IL_STORE, VB6_ADDR_FMEM, 32, false },
	{ "FMemStR4", IL_STORE, VB6_ADDR_FMEM, 32, false },
	{ "FMemStR8", IL_STORE, VB6_ADDR_FMEM, 64, false },
	{ "FMemStStr", IL_STORE, VB6_ADDR_FMEM, 32, false },
	{ "FMemStStrCopy", IL_STORE, VB6_ADDR_FMEM, 32, false },
	{ "FMemStUI1", IL_STORE, VB6_ADDR_FMEM, 8, false },
	{ "FStAd", IL_STORE, VB6_ADDR_FRAME, 32, false },
	{ "FStAdFunc", IL_STORE, VB6_ADDR_FRAME, 32, false },
	{ "FStAdFuncNoPop", IL_FST_NOPOP, 0, 0, false },
	{ "FStAdNoPop", IL_FST_NOPOP, 0, 0, false },
	{ "FStFPR4", IL_FPU_ST, VB6_ADDR_FRAME, 32, false },
	{ "FStFPR8", IL_FPU_ST, VB6_ADDR_FRAME, 64, false },
	{ "FStI2", IL_STORE, VB6_ADDR_FRAME, 16, false },
	{ "FStR4", IL_STORE, VB6_ADDR_FRAME, 32, false },
	{ "FStR8", IL_STORE, VB6_ADDR_FRAME, 64, false },
	{ "FStStr", IL_STORE, VB6_ADDR_FRAME, 32, false },
	{ "FStStrCopy", IL_STORE, VB6_ADDR_FRAME, 32, false },
	{ "FStStrNoPop", IL_FST_NOPOP, 0, 0, false },
	{ "FStUI1", IL_STORE, VB6_ADDR_FRAME, 8, false },
	{ "FStVar", IL_FST_VAR, 1, 0, true },
	{ "FStVarCopy", IL_FST_VAR, 1, 0, false },
	{ "FStVarCopyObj", IL_FST_VAR, 1, 0, false },
	{ "FStVarNoPop", IL_FST_VAR, 0, 0, false },
	{ "FStVarZero", IL_FST_VAR, 1, 0, true },
	{ "FnAbsCy", IL_ABS, 0, 64, false },
	{ "FnAbsI2", IL_ABS, 0, 16, false },
	{ "FnAbsI4", IL_ABS, 0, 32, false },
	{ "FnAbsR4", IL_FPU_UNOP, 0, 0, true },
	{ "GeCy", IL_CMP, VB6_CMP_GE, 64, true },
	{ "GeI2", IL_CMP, VB6_CMP_GE, 16, true },
	{ "GeI4", IL_CMP, VB6_CMP_GE, 32, true },
	{ "GeR4", IL_FPU_CMP, VB6_CMP_GE, 0, false },
	{ "GeR8", IL_FPU_CMP, VB6_CMP_GE, 0, false },
	{ "GeUI1", IL_CMP, VB6_CMP_GE, 8, false },
	{ "GetLastError", IL_NOP, 0, 0, false },
	{ "Gosub", IL_GOSUB, 0, 0, false },
	{ "GtCy", IL_CMP, VB6_CMP_GT, 64, true },
	{ "GtI2", IL_CMP, VB6_CMP_GT, 16, true },
	{ "GtI4", IL_CMP, VB6_CMP_GT, 32, true },
	{ "GtR4", IL_FPU_CMP, VB6_CMP_GT, 0, false },
	{ "GtUI1", IL_CMP, VB6_CMP_GT, 8, false },
	{ "IDvI2", IL_BINOP, VB6_BIN_DIV, 16, true },
	{ "IDvI4", IL_BINOP, VB6_BIN_DIV, 32, true },
	{ "IDvUI1", IL_BINOP, VB6_BIN_DIV, 8, false },
	{ "ILdAd", IL_LOAD, VB6_ADDR_INDIRECT, 32, false },
	{ "ILdFPR4", IL_FPU_LD, VB6_ADDR_INDIRECT, 32, false },
	{ "ILdFPR8", IL_FPU_LD, VB6_ADDR_INDIRECT, 64, false },
	{ "ILdI2", IL_LOAD, VB6_ADDR_INDIRECT, 16, true },
	{ "ILdI4", IL_LOAD, VB6_ADDR_INDIRECT, 32, false },
	{ "ILdPr", IL_LOAD_PR, VB6_ADDR_INDIRECT, 0, false },
	{ "ILdR8", IL_LOAD, VB6_ADDR_INDIRECT, 64, false },
	{ "ILdRf", IL_LOAD, VB6_ADDR_FRAME, 32, false },
	{ "ILdUI1", IL_LOAD, VB6_ADDR_INDIRECT, 8, false },
	{ "IStAd", IL_STORE, VB6_ADDR_INDIRECT, 32, false },
	{ "IStAdFunc", IL_STORE, VB6_ADDR_INDIRECT, 32, false },
	{ "IStFPR4", IL_FPU_ST, VB6_ADDR_INDIRECT, 32, false },
	{ "IStFPR8", IL_FPU_ST, VB6_ADDR_INDIRECT, 64, false },
	{ "IStI2", IL_STORE, VB6_ADDR_INDIRECT, 16, false },
	{ "IStI4", IL_STORE, VB6_ADDR_INDIRECT, 32, false },
	{ "IStR8", IL_STORE, VB6_ADDR_INDIRECT, 64, false },
	{ "IStStr", IL_STORE, VB6_ADDR_INDIRECT, 32, false },
	{ "IStStrCopy", IL_STORE, VB6_ADDR_INDIRECT, 32, false },
	{ "IStUI1", IL_STORE, VB6_ADDR_INDIRECT, 8, false },
	{ "ImpAdCallCbFrame", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallCy", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallFPR4", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallHresult", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallI2", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallI4", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallNonVirt", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallR4", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallR8", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdCallUI1", IL_IMP_CALL, 0, 0, false },
	{ "ImpAdLdCy", IL_LOAD, VB6_ADDR_IMPAD, 64, false },
	{ "ImpAdLdFPR4", IL_FPU_LD, VB6_ADDR_IMPAD, 32, false },
	{ "ImpAdLdFPR8", IL_FPU_LD, VB6_ADDR_IMPAD, 64, false },
	{ "ImpAdLdI2", IL_LOAD, VB6_ADDR_IMPAD, 16, true },
	{ "ImpAdLdI4", IL_LOAD, VB6_ADDR_IMPAD, 32, false },
	{ "ImpAdLdPr", IL_LOAD_PR, VB6_ADDR_IMPAD, 0, true },
	{ "ImpAdLdRf", IL_LOAD_RF, VB6_ADDR_IMPAD, 0, false },
	{ "ImpAdLdStr", IL_LOAD, VB6_ADDR_IMPAD, 32, false },
	{ "ImpAdLdUI1", IL_LOAD, VB6_ADDR_IMPAD, 8, false },
	{ "ImpAdStAd", IL_STORE, VB6_ADDR_IMPAD, 32, false },
	{ "ImpAdStAdFunc", IL_STORE, VB6_ADDR_IMPAD, 32, false },
	{ "ImpAdStCy", IL_STORE, VB6_ADDR_IMPAD, 64, false },
	{ "ImpAdStFPR4", IL_FPU_ST, VB6_ADDR_IMPAD, 32, false },
	{ "ImpAdStFPR8", IL_FPU_ST, VB6_ADDR_IMPAD, 64, false },
	{ "ImpAdStI2", IL_STORE, VB6_ADDR_IMPAD, 16, false },
	{ "ImpAdStR4", IL_STORE, VB6_ADDR_IMPAD, 32, false },
	{ "ImpAdStR8", IL_STORE, VB6_ADDR_IMPAD, 64, false },
	{ "ImpAdStStr", IL_STORE, VB6_ADDR_IMPAD, 32, false },
	{ "ImpAdStStrCopy", IL_STORE, VB6_ADDR_IMPAD, 32, false },
	{ "ImpAdStUI1", IL_STORE, VB6_ADDR_IMPAD, 8, false },
	{ "ImpI4", IL_BINOP, VB6_BIN_IMP, 32, true },
	{ "ImpUI1", IL_BINOP, VB6_BIN_IMP, 8, false },
	{ "LargeBos", IL_NOP, 0, 0, false },
	{ "LdFrameRf", IL_LOAD_RF, VB6_ADDR_FRAME, 0, false },
	{ "LeCy", IL_CMP, VB6_CMP_LE, 64, true },
	{ "LeI2", IL_CMP, VB6_CMP_LE, 16, true },
	{ "LeI4", IL_CMP, VB6_CMP_LE, 32, true },
	{ "LeR4", IL_FPU_CMP, VB6_CMP_LE, 0, false },
	{ "LeR8", IL_FPU_CMP, VB6_CMP_LE, 0, false },
	{ "LeUI1", IL_CMP, VB6_CMP_LE, 8, false },
	{ "LitCy", IL_LIT_64, 0, 0, false },
	{ "LitCy4", IL_LIT_CY4, 0, 0, false },
	{ "LitDate", IL_FPU_LIT, 0, 64, false },
	{ "LitI2", IL_LIT_I2, 0, 0, false },
	{ "LitI2FP", IL_FPU_LIT, 0, 16, false },
	{ "LitI2_Byte", IL_LIT_I2_BYTE, 0, 0, false },
	{ "LitI4", IL_LIT_I4, 0, 0, false },
	{ "LitNothing", IL_LIT_ZERO, 0, 0, false },
	{ "LitR4FP", IL_FPU_LIT, 0, 32, false },
	{ "LitR8", IL_LIT_64, 0, 0, false },
	{ "LitR8FP", IL_FPU_LIT, 0, 64, false },
	{ "LitStr", IL_LIT_STR, 0, 0, false },
	{ "LitVarCy", IL_LIT_VAR, VB6_VT_CY, 8, false },
	{ "LitVarDate", IL_LIT_VAR, VB6_VT_DATE, 8, false },
	{ "LitVarI2", IL_LIT_VAR, VB6_VT_I2, 2, false },
	{ "LitVarI4", IL_LIT_VAR, VB6_VT_I4, 4, false },
	{ "LitVarR4", IL_LIT_VAR, VB6_VT_R4, 4, false },
	{ "LitVarR8", IL_LIT_VAR, VB6_VT_R8, 8, false },
	{ "LitVarStr", IL_LIT_VAR, VB6_VT_BSTR, 0, false },
	{ "LitVarUI1", IL_LIT_VAR, VB6_VT_UI1, 1, false },
	{ "LitVar_Empty", IL_LIT_VAR, VB6_VT_EMPTY, 0, false },
	{ "LitVar_FALSE", IL_LIT_VAR, VB6_VT_BOOL, 0, false },
	{ "LitVar_Missing", IL_LIT_VAR, VB6_VT_ERROR, 0, false },
	{ "LitVar_Null", IL_LIT_VAR, VB6_VT_NULL, 0, false },
	{ "LitVar_TRUE", IL_LIT_VAR, VB6_VT_BOOL, 0, true },
	{ "LtCy", IL_CMP, VB6_CMP_LT, 64, true },
	{ "LtI2", IL_CMP, VB6_CMP_LT, 16, true },
	{ "LtI4", IL_CMP, VB6_CMP_LT, 32, true },
	{ "LtR4", IL_FPU_CMP, VB6_CMP_LT, 0, false },
	{ "LtR8", IL_FPU_CMP, VB6_CMP_LT, 0, false },
	{ "LtUI1", IL_CMP, VB6_CMP_LT, 8, false },
	{ "MemLdFPR4", IL_FPU_LD, VB6_ADDR_MEMBER, 32, false },
	{ "MemLdFPR8", IL_FPU_LD, VB6_ADDR_MEMBER, 64, false },
	{ "MemLdI2", IL_LOAD, VB6_ADDR_MEMBER, 16, true },
	{ "MemLdPr", IL_LOAD_PR, VB6_ADDR_MEMBER, 0, false },
	{ "MemLdR4", IL_LOAD, VB6_ADDR_MEMBER, 32, false },
	{ "MemLdR8", IL_LOAD, VB6_ADDR_MEMBER, 64, false },
	{ "MemLdRfVar", IL_LOAD_RF, VB6_ADDR_MEMBER, 0, false },
	{ "MemLdStr", IL_LOAD, VB6_ADDR_MEMBER, 32, false },
	{ "MemLdUI1", IL_LOAD, VB6_ADDR_MEMBER, 8, false },
	{ "MemStAd", IL_STORE, VB6_ADDR_MEMBER, 32, false },
	{ "MemStAdFunc", IL_STORE, VB6_ADDR_MEMBER, 32, false },
	{ "MemStCy", IL_STORE, VB6_ADDR_MEMBER, 64, false },
	{ "MemStFPR4", IL_FPU_ST, VB6_ADDR_MEMBER, 32, false },
	{ "MemStFPR8", IL_FPU_ST, VB6_ADDR_MEMBER, 64, false },
	{ "MemStI2", IL_STORE, VB6_ADDR_MEMBER, 16, false },
	{ "MemStI4", IL_STORE, VB6_ADDR_MEMBER, 32, false },
	{ "MemStR4", IL_STORE, VB6_ADDR_MEMBER, 32, false },
	{ "MemStR8", IL_STORE, VB6_ADDR_MEMBER, 64, false },
	{ "MemStStr", IL_STORE, VB6_ADDR_MEMBER, 32, false },
	{ "MemStStrCopy", IL_STORE, VB6_ADDR_MEMBER, 32, false },
	{ "MemStUI1", IL_STORE, VB6_ADDR_MEMBER, 8, false },
	{ "ModI2", IL_BINOP, VB6_BIN_MOD, 16, true },
	{ "ModI4", IL_BINOP, VB6_BIN_MOD, 32, true },
	{ "ModUI1", IL_BINOP, VB6_BIN_MOD, 8, false },
	{ "MulI2", IL_BINOP, VB6_BIN_MUL, 16, true },
	{ "MulI4", IL_BINOP, VB6_BIN_MUL, 32, true },
	{ "MulR4", IL_FPU_BINOP, VB6_BIN_MUL, 0, false },
	{ "MulR8", IL_FPU_BINOP, VB6_BIN_MUL, 0, false },
	{ "MulUI1", IL_BINOP, VB6_BIN_MUL, 8, false },
	{ "NeCy", IL_CMP, VB6_CMP_NE, 64, true },
	{ "NeI2", IL_CMP, VB6_CMP_NE, 16, true },
	{ "NeI4", IL_CMP, VB6_CMP_NE, 32, true },
	{ "NeR4", IL_FPU_CMP, VB6_CMP_NE, 0, false },
	{ "NeR8", IL_FPU_CMP, VB6_CMP_NE, 0, false },
	{ "NeUI1", IL_CMP, VB6_CMP_NE, 8, false },
	{ "NotI4", IL_NOT, 0, 32, false },
	{ "NotUI1", IL_NOT, 0, 8, false },
	{ "OnErrorGoto", IL_NOP, 0, 0, false },
	{ "OnGosub", IL_SWITCH, 0, 0, true },
	{ "OnGoto", IL_SWITCH, 0, 0, false },
	{ "OrI2", IL_BINOP, VB6_BIN_OR, 16, true },
	{ "OrI4", IL_BINOP, VB6_BIN_OR, 32, true },
	{ "PopAd", IL_POP_DROP, 0, 0, false },
	{ "PopAdLd4", IL_POP_AD_LD4, 0, 0, false },
	{ "PopAdLdVar", IL_POP_AD_LD_VAR, 0, 0, false },
	{ "PopFPR4", IL_FPU_POP_STK, 0, 32, false },
	{ "PopFPR8", IL_FPU_POP_STK, 0, 64, false },
	{ "PopTmpLdAd1", IL_POP_TMP_LD_AD, 0, 8, false },
	{ "PopTmpLdAd2", IL_POP_TMP_LD_AD, 0, 16, false },
	{ "PopTmpLdAd8", IL_POP_TMP_LD_AD, 0, 64, false },
	{ "PopTmpLdAdFPR4", IL_POP_TMP_LD_AD_FP, 0, 32, false },
	{ "PopTmpLdAdFPR8", IL_POP_TMP_LD_AD_FP, 0, 64, false },
	{ "PopTmpLdAdStr", IL_POP_TMP_LD_AD, 0, 32, false },
	{ "PopTmpLdAdVar", IL_POP_TMP_LD_AD_VAR, 0, 0, false },
	{ "Return", IL_RETURN, 0, 0, false },
	{ "Stop", IL_NOP, 0, 0, false },
	{ "SubCy", IL_BINOP, VB6_BIN_SUB, 64, true },
	{ "SubI2", IL_BINOP, VB6_BIN_SUB, 16, true },
	{ "SubI4", IL_BINOP, VB6_BIN_SUB, 32, true },
	{ "SubR4", IL_FPU_BINOP, VB6_BIN_SUB, 0, false },
	{ "SubUI1", IL_BINOP, VB6_BIN_SUB, 8, false },
	{ "ThisVCall", IL_VCALL, 0, 0, true },
	{ "ThisVCallAd", IL_VCALL, 0, 0, true },
	{ "ThisVCallCbFrame", IL_VCALL, 0, 0, true },
	{ "ThisVCallCy", IL_VCALL, 0, 0, true },
	{ "ThisVCallHidden", IL_VCALL, 0, 0, true },
	{ "ThisVCallHresult", IL_VCALL, 0, 0, true },
	{ "ThisVCallI2", IL_VCALL, 0, 0, true },
	{ "ThisVCallR4", IL_VCALL, 0, 0, true },
	{ "ThisVCallR8", IL_VCALL, 0, 0, true },
	{ "ThisVCallUI1", IL_VCALL, 0, 0, true },
	{ "UMiCy", IL_UMI, 0, 64, false },
	{ "UMiI2", IL_UMI, 0, 16, false },
	{ "UMiI4", IL_UMI, 0, 32, false },
	{ "UMiR4", IL_FPU_UNOP, 0, 0, false },
	{ "UMiR8", IL_FPU_UNOP, 0, 0, false },
	{ "VCallAd", IL_VCALL, 0, 0, false },
	{ "VCallCbFrame", IL_VCALL, 0, 0, false },
	{ "VCallCy", IL_VCALL, 0, 0, false },
	{ "VCallFPR8", IL_VCALL, 0, 0, false },
	{ "VCallHresult", IL_VCALL, 0, 0, false },
	{ "VCallR4", IL_VCALL, 0, 0, false },
	{ "VCallR8", IL_VCALL, 0, 0, false },
	{ "VCallStr", IL_VCALL, 0, 0, false },
	{ "VCallUI1", IL_VCALL, 0, 0, false },
	{ "XorI4", IL_BINOP, VB6_BIN_XOR, 32, true },
	{ "ZeroRetVal", IL_ZERO_RETVAL, 0, 0, false },
};

static const Vb6IlRule *find_il_rule(RZ_NONNULL const char *name) {
	ut8 first = (ut8)name[0];
	size_t lo = 0;
	size_t hi = RZ_ARRAY_SIZE(vb6_il_rules);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		const char *cur = vb6_il_rules[mid].name;
		int cmp = (int)(ut8)cur[0] - (int)first;
		if (!cmp) {
			cmp = strcmp(cur, name);
		}
		if (!cmp) {
			return &vb6_il_rules[mid];
		}
		if (cmp < 0) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	return NULL;
}

/**
 * \brief Lift a decoded VB6 P-code instruction into an RzIL effect.
 *
 * Returns NULL for high-level COM/Variant/runtime opcodes without a direct
 * register/stack/memory semantics model.
 */
RZ_IPI RZ_OWN RzILOpEffect *vb6_il_lift(RZ_NONNULL const Vb6Instruction *insn, ut64 addr) {
	rz_return_val_if_fail(insn && insn->opcode && insn->opcode->name, NULL);
	const Vb6IlRule *rule = find_il_rule(insn->opcode->name);
	if (!rule) {
		return NULL;
	}
	switch ((Vb6IlKind)rule->kind) {
	case IL_NOP:
		return NOP();
	case IL_POP_DROP:
		return SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES)));
	case IL_BRANCH: {
		ut64 target = vb6_branch_target(insn, 'l', (ut16)insn->args[0]);
		return target != UT64_MAX ? JMP(U32((ut32)target)) : NULL;
	}
	case IL_BRANCH_COND: {
		ut64 target = vb6_branch_target(insn, 'l', (ut16)insn->args[0]);
		if (target == UT64_MAX) {
			return NULL;
		}
		RzILOpBool *cond = rule->flag
			? IS_ZERO(UNSIGNED(16, VARL("c")))
			: NON_ZERO(UNSIGNED(16, VARL("c")));
		return SEQ3(
			SETL("c", LOADW(32, VARG("esp"))),
			SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
			BRANCH(cond, JMP(U32((ut32)target)), NOP()));
	}
	case IL_GOSUB: {
		ut64 target = vb6_branch_target(insn, 'l', (ut16)insn->args[0]);
		if (target == UT64_MAX) {
			return NULL;
		}
		return SEQ3(
			SETG("esp", SUB(VARG("esp"), U32(VB6_SLOT_BYTES))),
			STOREW(VARG("esp"), U32((ut32)(addr + insn->size))),
			JMP(U32((ut32)target)));
	}
	case IL_RETURN:
		return SEQ3(
			SETL("ret", LOADW(32, VARG("esp"))),
			SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
			JMP(VARL("ret")));
	case IL_SWITCH:
		return lift_switch(insn, addr, rule->flag);
	case IL_EXIT_HRESULT:
		return lift_exit_proc(U32(0));
	case IL_EXIT_RETVAL: {
		RzILOpBitVector *slot = SUB(VARG("ebp"), U32(rule->sub));
		RzILOpBitVector *val = rule->width == 8
			? UNSIGNED(32, LOAD(slot))
			: (rule->width == 16 ? SIGNED(32, LOADW(16, slot)) : LOADW(32, slot));
		return lift_exit_proc(val);
	}
	case IL_ZERO_RETVAL:
		return STOREW(SUB(VARG("ebp"), U32(0x88)), U32(0));
	case IL_IMP_CALL:
		if (insn->callee == UT64_MAX) {
			return NULL;
		}
		return SEQ3(
			SETG("esp", SUB(VARG("esp"), U32(VB6_SLOT_BYTES))),
			STOREW(VARG("esp"), U32((ut32)(addr + insn->size))),
			JMP(U32((ut32)insn->callee)));
	case IL_VCALL:
		return lift_vcall(insn, addr, rule->flag);
	case IL_LIT_I2_BYTE:
		return push32(S32((st8)insn->args[0]));
	case IL_LIT_I2:
		return push32(S32((st16)insn->args[0]));
	case IL_LIT_I4:
		return push32(U32((ut32)insn->args[0]));
	case IL_LIT_64:
		return push64(U64(insn->args[0]));
	case IL_LIT_CY4:
		return push64(S64((st32)insn->args[0]));
	case IL_LIT_ZERO:
		return push32(U32(0));
	case IL_LIT_STR:
		return push32(U32(insn->ptr != UT64_MAX ? (ut32)insn->ptr : 0));
	case IL_LIT_VAR:
		return lift_lit_var(insn, rule->sub, rule->width, rule->flag);
	case IL_FPU_LIT:
		if (rule->width == 16) {
			return fpu_push(F2BV(SINT2F(RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE, S16((st16)insn->args[0]))));
		}
		if (rule->width == 32) {
			return fpu_push(F2BV(FCONVERT(RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE, FLOATV32(U32((ut32)insn->args[0])))));
		}
		return fpu_push(U64(insn->args[0]));
	case IL_LOAD_RF: {
		RzILOpBitVector *a = resolve_addr((Vb6AddrMode)rule->sub, insn);
		return a ? push32(a) : NULL;
	}
	case IL_LOAD: {
		RzILOpBitVector *a = resolve_addr((Vb6AddrMode)rule->sub, insn);
		return a ? load_push(a, rule->width, rule->flag) : NULL;
	}
	case IL_FLD_ZERO:
		return SEQ4(
			SETL("a", frame_addr(insn->args[0])),
			SETL("v", LOADW(32, VARL("a"))),
			STOREW(VARL("a"), U32(0)),
			push32(VARL("v")));
	case IL_LOAD_PR: {
		RzILOpBitVector *a = resolve_addr((Vb6AddrMode)rule->sub, insn);
		if (!a) {
			return NULL;
		}
		return SETG("pr", rule->flag ? a : LOADW(32, a));
	}
	case IL_FLD_PR_THIS:
		return SETG("pr", LOADW(32, ADD(VARG("ebp"), U32(8))));
	case IL_STORE: {
		RzILOpBitVector *a = resolve_addr((Vb6AddrMode)rule->sub, insn);
		return a ? pop_store(a, rule->width) : NULL;
	}
	case IL_FST_NOPOP:
		return STOREW(frame_addr(insn->args[0]), LOADW(32, VARG("esp")));
	case IL_FST_VAR:
		return lift_fst_var(insn->args[0], rule->sub != 0, rule->flag);
	case IL_FPU_LD: {
		RzILOpBitVector *a = resolve_addr((Vb6AddrMode)rule->sub, insn);
		return a ? fpu_load_push(a, rule->width) : NULL;
	}
	case IL_FPU_ST: {
		RzILOpBitVector *a = resolve_addr((Vb6AddrMode)rule->sub, insn);
		return a ? fpu_pop_store(a, rule->width) : NULL;
	}
	case IL_FPU_POP_STK:
		if (rule->width == 32) {
			return SEQ3(
				SETL("v", F2BV(FCONVERT(RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE, FLOATV64(VARG("st0"))))),
				fpu_pop(),
				push32(VARL("v")));
		}
		return SEQ3(SETL("v", VARG("st0")), fpu_pop(), push64(VARL("v")));
	case IL_FFREE1:
		if (rule->flag) {
			return SEQ3(
				SETL("a", frame_addr(insn->args[0])),
				STOREW(VARL("a"), U64(0)),
				STOREW(ADD(VARL("a"), U32(8)), U64(0)));
		}
		return STOREW(frame_addr(insn->args[0]), U32(0));
	case IL_FFREE_LIST:
		return lift_free_list(insn, rule->flag);
	case IL_POP_AD_LD4:
		return STOREW(VARG("esp"), LOADW(32, LOADW(32, VARG("esp"))));
	case IL_POP_AD_LD_VAR:
		return SEQ4(
			SETL("p", LOADW(32, VARG("esp"))),
			SETG("esp", SUB(VARG("esp"), U32(12))),
			STOREW(VARG("esp"), LOADW(64, VARL("p"))),
			STOREW(ADD(VARG("esp"), U32(8)), LOADW(64, ADD(VARL("p"), U32(8)))));
	case IL_POP_TMP_LD_AD:
		return lift_pop_tmp_ld_ad(insn->args[0], rule->width);
	case IL_POP_TMP_LD_AD_VAR:
		return SEQ6(
			SETL("lo", LOADW(64, VARG("esp"))),
			SETL("hi", LOADW(64, ADD(VARG("esp"), U32(8)))),
			SETG("esp", ADD(VARG("esp"), U32(12))),
			SETL("a", frame_addr(insn->args[0])),
			SEQ2(STOREW(VARL("a"), VARL("lo")), STOREW(ADD(VARL("a"), U32(8)), VARL("hi"))),
			STOREW(VARG("esp"), VARL("a")));
	case IL_POP_TMP_LD_AD_FP:
		return SEQ3(
			SETL("a", frame_addr(insn->args[0])),
			fpu_pop_store(VARL("a"), rule->width),
			push32(VARL("a")));
	case IL_BINOP:
		return lift_binop((Vb6BinOp)rule->sub, rule->width, rule->flag);
	case IL_FPU_BINOP:
		return lift_fpu_binop((Vb6BinOp)rule->sub);
	case IL_CMP:
		return lift_cmp((Vb6CmpOp)rule->sub, rule->width, rule->flag);
	case IL_FPU_CMP:
		return lift_fpu_cmp((Vb6CmpOp)rule->sub);
	case IL_BETWEEN:
		return lift_between(rule->width, rule->flag);
	case IL_UMI:
		if (rule->width == 64) {
			return STOREW(VARG("esp"), NEG(LOADW(64, VARG("esp"))));
		}
		return rule->width == 16
			? STOREW(VARG("esp"), SIGNED(32, NEG(UNSIGNED(16, LOADW(32, VARG("esp"))))))
			: STOREW(VARG("esp"), NEG(LOADW(32, VARG("esp"))));
	case IL_ABS:
		if (rule->width == 64) {
			return SEQ2(
				SETL("v", LOADW(64, VARG("esp"))),
				STOREW(VARG("esp"), ITE(SLT(VARL("v"), S64(0)), NEG(VARL("v")), VARL("v"))));
		}
		return rule->width == 16
			? SEQ2(
				  SETL("v", UNSIGNED(16, LOADW(32, VARG("esp")))),
				  STOREW(VARG("esp"), SIGNED(32, ITE(SLT(VARL("v"), S16(0)), NEG(VARL("v")), VARL("v")))))
			: SEQ2(
				  SETL("v", LOADW(32, VARG("esp"))),
				  STOREW(VARG("esp"), ITE(SLT(VARL("v"), S32(0)), NEG(VARL("v")), VARL("v"))));
	case IL_FPU_UNOP:
		return SETG("st0",
			F2BV(rule->flag ? FABS(FLOATV64(VARG("st0"))) : FNEG(FLOATV64(VARG("st0")))));
	case IL_NOT:
		return rule->width == 8
			? STOREW(VARG("esp"), UNSIGNED(32, LOGNOT(UNSIGNED(8, LOADW(32, VARG("esp"))))))
			: STOREW(VARG("esp"), LOGNOT(LOADW(32, VARG("esp"))));
	case IL_CI2I4:
		return STOREW(VARG("esp"), SIGNED(32, UNSIGNED(16, LOADW(32, VARG("esp")))));
	case IL_TRUNC8:
		return STOREW(VARG("esp"), UNSIGNED(32, UNSIGNED(8, LOADW(32, VARG("esp")))));
	case IL_CBOOL:
		if (rule->width == 64) {
			return SEQ3(
				SETL("v", LOADW(64, VARG("esp"))),
				SETG("esp", ADD(VARG("esp"), U32(VB6_SLOT_BYTES))),
				STOREW(VARG("esp"), vb6_bool(NON_ZERO(VARL("v")))));
		}
		return STOREW(VARG("esp"),
			vb6_bool(NON_ZERO(rule->width == 8 ? UNSIGNED(8, LOADW(32, VARG("esp"))) : LOADW(32, VARG("esp")))));
	case IL_CVAR:
		return lift_cvar(insn, rule->sub, rule->width, rule->flag);
	case IL_FPU_CONV:
		return lift_fpu_conv((Vb6FpConvOp)rule->sub, rule->width);
	}
	return NULL;
}

#include <rz_il/rz_il_opbuilder_end.h>
