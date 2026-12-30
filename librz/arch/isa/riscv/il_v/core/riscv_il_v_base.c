// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v_base.h"
#include "riscv_il_v_element_processor.h"
#include "../../riscv_il_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

static const char *const rvv_vnames[32] = {
	"v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
	"v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
	"v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
	"v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31"
};

int rvv_vreg_index(uint32_t reg) {
	/* Most RVV instructions decode an encoded vN operand as RISCV_REG_Vn,
	 * regardless of the dynamic LMUL in vtype. Instructions with a statically
	 * fixed register-group size, including vmv2r.v, vmv4r.v, and vmv8r.v,
	 * instead decode to LLVM's VnM2/VnM4/VnM8 physical super-register enums.
	 * Although all of those enums print as vN and encode the same five-bit base
	 * register number, Capstone preserves the distinct enum in operand details.
	 * Keep every aligned grouped-register case: every one can occur as an
	 * instruction operand. */
	if (reg >= RISCV_REG_V0 && reg <= RISCV_REG_V31) {
		return (int)(reg - RISCV_REG_V0);
	}
	switch (reg) {
	case RISCV_REG_V0M2:
	case RISCV_REG_V0M4:
	case RISCV_REG_V0M8: return 0;
	case RISCV_REG_V2M2: return 2;
	case RISCV_REG_V4M2:
	case RISCV_REG_V4M4: return 4;
	case RISCV_REG_V6M2: return 6;
	case RISCV_REG_V8M2:
	case RISCV_REG_V8M4:
	case RISCV_REG_V8M8: return 8;
	case RISCV_REG_V10M2: return 10;
	case RISCV_REG_V12M2:
	case RISCV_REG_V12M4: return 12;
	case RISCV_REG_V14M2: return 14;
	case RISCV_REG_V16M2:
	case RISCV_REG_V16M4:
	case RISCV_REG_V16M8: return 16;
	case RISCV_REG_V18M2: return 18;
	case RISCV_REG_V20M2:
	case RISCV_REG_V20M4: return 20;
	case RISCV_REG_V22M2: return 22;
	case RISCV_REG_V24M2:
	case RISCV_REG_V24M4:
	case RISCV_REG_V24M8: return 24;
	case RISCV_REG_V26M2: return 26;
	case RISCV_REG_V28M2:
	case RISCV_REG_V28M4: return 28;
	case RISCV_REG_V30M2: return 30;
	default: return -1;
	}
}

bool rvv_has_mask_operand(const cs_riscv *ri, unsigned operand_count) {
	return ri->op_count == operand_count + 1 &&
		ri->operands[operand_count].type == RISCV_OP_REG &&
		ri->operands[operand_count].reg == RISCV_REG_V0;
}

RzILOpBool *rvv_or(RzILOpBool *a, RzILOpBool *b) {
	return a ? OR(a, b) : b;
}

RzILOpBool *rvv_and(RzILOpBool *a, RzILOpBool *b) {
	return a ? AND(a, b) : b;
}

/* vtype[5:3] and vtype[2:0] of a vtype value, e.g. one vset* is about to write. */
RzILOpBitVector *rvv_vtype_vsew(RzILOpBitVector *vtype, ut32 xlen) {
	return UNSIGNED(3, SHIFTR0(vtype, UN(xlen, 3)));
}

RzILOpBitVector *rvv_vtype_vlmul(RzILOpBitVector *vtype) {
	return UNSIGNED(3, vtype);
}

RzILOpBitVector *rvv_vsew(ut32 xlen) {
	return rvv_vtype_vsew(VARG("vtype"), xlen);
}

/* vill clear and SEW <= 64. */
RzILOpBool *rvv_vtype_valid(ut32 xlen) {
	return AND(INV(MSB(VARG("vtype"))), ULT(rvv_vsew(xlen), UN(3, 4)));
}

RzILOpEffect *rvv_reset_vstart(ut32 xlen) {
	return SETG("vstart", UN(xlen, 0));
}

/* VLEN / EEW, for an EEW held in an XLEN-wide local. */
RzILOpBitVector *rvv_elements_per_register(const char *eew_local, ut32 xlen) {
	return DIV(UN(xlen, RVV_VLEN), VARL(eew_local));
}

RzILOpBitVector *rvv_sew_xlen(ut32 xlen) {
	return SHIFTL0(UN(xlen, 8), rvv_vsew(xlen));
}

RzILOpBitVector *rvv_eew_for_shift(ut32 xlen, int eew_shift) {
	RzILOpBitVector *sew = rvv_sew_xlen(xlen);
	if (eew_shift > 0) {
		return SHIFTL0(sew, UN(xlen, eew_shift));
	}
	if (eew_shift < 0) {
		return SHIFTR0(sew, UN(xlen, -eew_shift));
	}
	return sew;
}

/* VLMAX = LMUL * VLEN / SEW under the vtype value vtype (owned). */
RzILOpBitVector *rvv_vlmax(ut32 xlen, RzILOpBitVector *vtype) {
	RzILOpBitVector *lmul = rvv_vtype_vlmul(DUP(vtype));
	RzILOpBitVector *base = ITE(EQ(DUP(lmul), UN(3, 1)), UN(xlen, 128),
		ITE(EQ(DUP(lmul), UN(3, 2)), UN(xlen, 256), ITE(EQ(DUP(lmul), UN(3, 3)), UN(xlen, 512), ITE(EQ(DUP(lmul), UN(3, 5)), UN(xlen, 8), ITE(EQ(DUP(lmul), UN(3, 6)), UN(xlen, 16), ITE(EQ(lmul, UN(3, 7)), UN(xlen, 32), UN(xlen, 64)))))));
	RzILOpBitVector *vsew = rvv_vtype_vsew(vtype, xlen);
	return SHIFTR0(base, vsew);
}

const char *rvv_vreg_name(unsigned reg) {
	return rvv_vnames[reg];
}

/* Whether the offset chunk_local is chunk. */
static RzILOpBool *rvv_chunk_is(const char *chunk_local, int chunk, ut32 xlen) {
	return chunk ? EQ(VARL(chunk_local), UN(xlen, chunk)) : IS_ZERO(VARL(chunk_local));
}

/* The register at offset chunk_local in the group of chunk_count registers at
 * base. The offset must be inside the group, so the last register needs no test. */
RzILOpBitVector *rvv_select_physical_register(int base, int chunk_count, const char *chunk_local, ut32 xlen) {
	int last = chunk_count - 1;
	RzILOpBitVector *result = VARG(rvv_vnames[base + last]);
	for (int chunk = last - 1; chunk >= 0; chunk--) {
		result = ITE(rvv_chunk_is(chunk_local, chunk, xlen), VARG(rvv_vnames[base + chunk]), result);
	}
	return result;
}

/* Write value_local to the register that rvv_select_physical_register() reads. */
RzILOpEffect *rvv_commit_physical_register(int base, int chunk_count, const char *chunk_local, const char *value_local, ut32 xlen) {
	int last = chunk_count - 1;
	RzILOpEffect *result = SETG(rvv_vnames[base + last], VARL(value_local));
	for (int chunk = last - 1; chunk >= 0; chunk--) {
		result = BRANCH(rvv_chunk_is(chunk_local, chunk, xlen),
			SETG(rvv_vnames[base + chunk], VARL(value_local)), result);
	}
	return result;
}

RvvLmulExponent rvv_lmul_exp(unsigned enc) {
	static const RvvLmulExponent exps[8] = {
		{ true, 0 }, { true, 1 }, { true, 2 }, { true, 3 },
		{ false, 0 }, { true, -3 }, { true, -2 }, { true, -1 }
	};
	return exps[enc & 7];
}

int rvv_regs_for_exp(int exp) {
	return exp <= 0 ? 1 : 1 << exp;
}

bool rvv_regs_overlap(int a, int a_regs, int b, int b_regs) {
	return a < b + b_regs && b < a + a_regs;
}

bool is_valid_base_for_group(int base, int exp) {
	if (base < 0 || exp < RVV_LMUL_EXP_MIN || exp > RVV_LMUL_EXP_MAX) {
		return false;
	}
	int regs = rvv_regs_for_exp(exp);
	/*
	 * regs | regs - 1 | alignment mask | valid base registers
	 *    1 |        0 |           000b | v0-v31
	 *    2 |        1 |           001b | v0, v2, ..., v30
	 *    4 |        3 |           011b | v0, v4, ..., v28
	 *    8 |        7 |           111b | v0, v8, v16, v24
	 */
	bool naturally_aligned = !(base & (regs - 1));
	return naturally_aligned && base + regs <= 32;
}

static bool rvv_source_layout_ok(const RvvOperandLayout *l, int lexp, int dregs, int source_base, int source_eew_shift) {
	if (source_base < 0) {
		return true;
	}
	int sexp = lexp + source_eew_shift;
	if (!is_valid_base_for_group(source_base, sexp)) {
		return false;
	}
	if (l->destination_kind == RVV_DESTINATION_NONE) {
		/* no destination group to overlap */
		return true;
	}
	int sregs = rvv_regs_for_exp(sexp);
	/*
	 * think of groups as half-open intervals on a "number line" with register indices
	 *
	 *   destination: [ destination_base, destination_base + dregs )
	 *   source:      [ source_base,      source_base + sregs      )
	 *
	 * Overlap ([0,4) with [2,6)):
	 *
	 *   registers:    0   1   2   3   4   5
	 *   destination: | D | D | D | D |
	 *   source:              | S | S | S | S |
	 *                              ^ shared registers 2 and 3
	 *
	 * Merely adjacent ([0,2) and [2,4)):
	 *
	 *   registers:    0   1   2   3   4   5
	 *   destination: | D | D |
	 *   source:              | S | S |
	 *                              ^ same boundary, no shared register
	 *
	 * Neither interval may start at or after the other interval's end.
	 */
	int dstart = l->destination_base;
	int dend = l->destination_base + dregs;
	int sstart = source_base;
	int send = source_base + sregs;
	bool overlap = dstart < send && sstart < dend;
	if (overlap && l->destination_kind == RVV_DESTINATION_MASK) {
		/* EEW = 1 is narrower than any source: overlap only at the source's lowest register. */
		return l->destination_base == source_base;
	}
	if (!overlap || l->destination_eew_shift == source_eew_shift) {
		return true;
	}
	if (l->destination_eew_shift < source_eew_shift) {
		return l->destination_base == source_base; /* narrow destination: low part */
	}
	return sexp >= 0 && source_base + sregs == l->destination_base + dregs; /* wide destination: high part */
}

int rvv_layout_shift(const RvvOperandLayout *layout, RvvOperandRole role) {
	switch (role) {
	case RVV_OPERAND_DST: return layout->destination_eew_shift;
	case RVV_OPERAND_SRC1: return layout->source1_eew_shift;
	case RVV_OPERAND_SRC2: return layout->source2_eew_shift;
	default: rz_warn_if_reached(); return 0;
	}
}

/* Every shift participates even when its base is negative. Such an operand
 * may be a scalar embedded in the lane expression, and a zero shift also
 * anchors SEW when all physical vector operands are wider than SEW. */
int rvv_layout_min_shift(const RvvOperandLayout *layout) {
	return RZ_MIN(layout->destination_eew_shift,
		RZ_MIN(layout->source1_eew_shift, layout->source2_eew_shift));
}

int rvv_layout_max_shift(const RvvOperandLayout *layout) {
	return RZ_MAX(layout->destination_eew_shift,
		RZ_MAX(layout->source1_eew_shift, layout->source2_eew_shift));
}

/* Whether two sources (a negative base means none) may be read together. A
 * register read with two EEWs is reserved. */
static bool rvv_source_eews_ok(int lmul_exp, int a_base, int a_eew_shift, int b_base, int b_eew_shift) {
	return a_base < 0 || b_base < 0 || a_eew_shift == b_eew_shift ||
		!rvv_regs_overlap(a_base, rvv_regs_for_exp(lmul_exp + a_eew_shift),
			b_base, rvv_regs_for_exp(lmul_exp + b_eew_shift));
}

/* Whether every static alignment, range and overlap rule holds under
 * LMUL = 2^lmul_exp. */
static bool rvv_layout_allows_lmul(const RvvOperandLayout *layout, int lmul_exp) {
	/* Only a destination group is aligned. A mask destination is one
	 * register at any base; RVV_DESTINATION_NONE has no destination here. */
	bool group_destination = layout->destination_kind == RVV_DESTINATION_GROUP;
	int destination_exp = lmul_exp + layout->destination_eew_shift;
	if (group_destination && !is_valid_base_for_group(layout->destination_base, destination_exp)) {
		return false;
	}
	/* A masked instruction may write v0 only when it writes a mask value. The mask
	 * has EEW = 1, so v0 is no other source either; QEMU allows that for compares
	 * and reductions. */
	if (layout->masked && group_destination &&
		(layout->destination_base == 0 || layout->source1_base == 0 || layout->source2_base == 0)) {
		return false;
	}
	if (!rvv_source_eews_ok(lmul_exp, layout->source1_base, layout->source1_eew_shift,
		    layout->source2_base, layout->source2_eew_shift)) {
		return false;
	}
	if (layout->destination_is_source &&
		(!rvv_source_eews_ok(lmul_exp, layout->destination_base, layout->destination_eew_shift,
			 layout->source1_base, layout->source1_eew_shift) ||
			!rvv_source_eews_ok(lmul_exp, layout->destination_base, layout->destination_eew_shift,
				layout->source2_base, layout->source2_eew_shift))) {
		return false;
	}
	int destination_regs = group_destination ? rvv_regs_for_exp(destination_exp) : 1;
	return rvv_source_layout_ok(layout, lmul_exp, destination_regs,
		       layout->source1_base, layout->source1_eew_shift) &&
		rvv_source_layout_ok(layout, lmul_exp, destination_regs,
			layout->source2_base, layout->source2_eew_shift);
}

/**
 * The LMULs under which the operands of layout are legal. The registers are
 * known at lift time, so this bounds how many registers each operand can span.
 *
 * The legal LMULs have no gaps. Halving LMUL keeps every base aligned and only
 * shrinks the groups, so it never adds an overlap. It can only take the EMUL of
 * an operand narrower than SEW below 1/8, which bounds the range from below.
 */
RvvLmulRange rvv_layout_lmul_range(const RvvOperandLayout *layout) {
	RvvLmulRange range = { .min_exp = RVV_LMUL_EXP_MAX + 1, .max_exp = RVV_LMUL_EXP_MAX };
	for (int exp = RVV_LMUL_EXP_MAX; exp >= RVV_LMUL_EXP_MIN; exp--) {
		if (!rvv_layout_allows_lmul(layout, exp)) {
			continue;
		}
		if (rvv_lmul_range_is_empty(range)) {
			range.max_exp = exp;
		} else {
			rz_warn_if_fail(range.min_exp == exp + 1);
		}
		range.min_exp = exp;
	}
	return range;
}

bool rvv_lmul_range_is_empty(RvvLmulRange range) {
	return range.min_exp > range.max_exp;
}

/* Whether bit vtype of legal is set. legal (owned) has a bit for every value of
 * vma:vta:vsew:vlmul; a vtype with any higher bit set, such as vill, is not legal. */
RzILOpBool *rvv_vtype_is_among(RzBitVector *legal, ut32 xlen) {
	return AND(ULE(VARG("vtype"), UN(xlen, RVV_VTYPE_COUNT - 1)),
		LSB(SHIFTR0(rz_il_op_new_bitv(legal), VARG("vtype"))));
}

/* The runtime check that vtype is legal for layout; range is the result of
 * rvv_layout_lmul_range() for the same layout. */
RzILOpBool *rvv_layout_legal(const RvvOperandLayout *layout, RvvLmulRange range, ut32 xlen) {
	/* Every operand's actual EEW must remain in [8, ELEN = 64]. */
	int min_shift = layout->destination_eew_shift;
	int max_shift = layout->destination_eew_shift;
	if (layout->source1_base >= 0) {
		min_shift = RZ_MIN(min_shift, layout->source1_eew_shift);
		max_shift = RZ_MAX(max_shift, layout->source1_eew_shift);
	}
	if (layout->source2_base >= 0) {
		min_shift = RZ_MIN(min_shift, layout->source2_eew_shift);
		max_shift = RZ_MAX(max_shift, layout->source2_eew_shift);
	}
	RzBitVector *legal = rz_bv_new(RVV_VTYPE_COUNT);
	for (ut32 vtype = 0; vtype < RVV_VTYPE_COUNT; vtype++) {
		int vsew = vtype >> 3 & 7;
		RvvLmulExponent lmul = rvv_lmul_exp(vtype & 7);
		bool sew_ok = vsew < 4 && vsew >= -min_shift && vsew <= 3 - max_shift;
		bool lmul_ok = lmul.valid && lmul.value >= range.min_exp && lmul.value <= range.max_exp;
		rz_bv_set(legal, vtype, sew_ok && lmul_ok);
	}
	return rvv_vtype_is_among(legal, xlen);
}

/* False exactly for the vlmul encodings under which the SEW-wide group at
 * group_base contains the single register reg (e.g. a mask source that must
 * not overlap the destination group). */
RzILOpBool *rvv_group_excludes_register(int group_base, int reg) {
	RzILOpBool *excludes = NULL;
	for (unsigned enc = 0; enc < 8; enc++) {
		RvvLmulExponent lmul = rvv_lmul_exp(enc);
		if (lmul.valid && reg >= group_base && reg < group_base + rvv_regs_for_exp(lmul.value)) {
			excludes = rvv_and(excludes, INV(EQ(rvv_vtype_vlmul(VARG("vtype")), UN(3, enc))));
		}
	}
	return excludes ? excludes : IL_TRUE;
}

RzILOpBitVector *rvv_elements_width(const char *width_varname) {
	return UNSIGNED(RVV_VLEN, VARL(width_varname));
}

/* Every element width local, with the RVV_VLEN wide locals derived from it: its lane
 * mask (the low width bits set) and its sign bit. */
static const struct {
	const char *width;
	const char *lane_mask;
	const char *sign_bit;
} rvv_element_widths[] = {
	{ "_rvv_eew", "_rvv_eew_mask", "_rvv_eew_sign_bit" },
	{ "_rvv_large_eew", "_rvv_large_eew_mask", "_rvv_large_eew_sign_bit" },
	{ "_rvv_reduction_eew", "_rvv_reduction_eew_mask", "_rvv_reduction_eew_sign_bit" },
	{ "_rvv_ei16_eew", "_rvv_ei16_eew_mask", "_rvv_ei16_eew_sign_bit" },
	{ "_rvv_sew", "_rvv_sew_mask", "_rvv_sew_sign_bit" },
};

static size_t rvv_element_width_index(const char *width_varname) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rvv_element_widths); i++) {
		if (RZ_STR_EQ(rvv_element_widths[i].width, width_varname)) {
			return i;
		}
	}
	rz_warn_if_reached();
	return 0;
}

/* Set an element width local together with its lane mask. width is owned. */
RzILOpEffect *rvv_set_element_width(const char *width_varname, RzILOpBitVector *width) {
	return SEQ2(SETL(width_varname, width),
		SETL(rvv_element_widths[rvv_element_width_index(width_varname)].lane_mask,
			rz_il_low_bits(rvv_elements_width(width_varname), RVV_VLEN, RVV_VLEN)));
}

/* Set the sign bit of an element width that is already set. Every sign extension and
 * signed saturation at that width needs it. */
RzILOpEffect *rvv_set_sign_bit(const char *width_varname) {
	return SETL(rvv_element_widths[rvv_element_width_index(width_varname)].sign_bit,
		riscv_il_sign_bit(rvv_elements_width(width_varname), RVV_VLEN));
}

RzILOpBitVector *rvv_elements_mask(const char *width_varname) {
	return VARL(rvv_element_widths[rvv_element_width_index(width_varname)].lane_mask);
}

/* 1 << (width - 1): the sign bit and signed minimum of a width-bit element. */
RzILOpBitVector *rvv_elements_sign_bit(const char *width_varname) {
	return VARL(rvv_element_widths[rvv_element_width_index(width_varname)].sign_bit);
}

/* The locals that lifters set in pre_loop or pre_element for the operations. */
const char *const RVV_SCALAR = "_rvv_scalar";
const char *const RVV_VXRM = "_rvv_vxrm";
const char *const RVV_SHIFT_DISTANCE = "_rvv_shift_distance";
const char *const RVV_RAW_RESULT = "_rvv_raw_result";
const char *const RVV_ROUNDED_RESULT = "_rvv_rounded_result";
const char *const RVV_SATURATED = "_rvv_saturated";

/* RVV scalar integer operands are sign-extended from XLEN and then truncated
 * to the operand EEW.  Keeping the upper container bits clear is important:
 * the fixed RVV_VLEN-bit value is a storage convention, not a widened value. */
RzILOpBitVector *rvv_x_element_operand(ut32 xlen, cs_insn *insn,
	unsigned operand_index, const char *width_varname) {
	RzILOpBitVector *value = riscv_il_get_reg(xlen,
		insn->detail->riscv.operands[operand_index].reg);
	value = SIGNED(RVV_VLEN, value);
	return LOGAND(value, rvv_elements_mask(width_varname));
}

RzILOpBitVector *rvv_simm5_element_operand(cs_insn *insn,
	unsigned operand_index, const char *width_varname) {
	ut64 immediate = (ut64)insn->detail->riscv.operands[operand_index].imm & 0x1f;
	RzILOpBitVector *value = UN(5, immediate);
	value = SIGNED(RVV_VLEN, value);
	return LOGAND(value, rvv_elements_mask(width_varname));
}

RzILOpBitVector *rvv_uimm5_element_operand(cs_insn *insn,
	unsigned operand_index, const char *width_varname) {
	ut64 immediate = (ut64)insn->detail->riscv.operands[operand_index].imm & 0x1f;
	return LOGAND(rvv_elements_const(immediate), rvv_elements_mask(width_varname));
}

/* vxrm occupies vcsr[2:1]: 0 RNU, 1 RNE, 2 RDN, 3 ROD. */
RzILOpBitVector *rvv_vxrm(ut32 xlen) {
	return UNSIGNED(2, SHIFTR0(VARG("vcsr"), UN(xlen, 1)));
}

/* vxsat occupies vcsr[0]. */
RzILOpEffect *rvv_set_vxsat_if(ut32 xlen, RzILOpBool *saturated) {
	return BRANCH(saturated, SETG("vcsr", LOGOR(VARG("vcsr"), UN(xlen, 1))), NOP());
}
