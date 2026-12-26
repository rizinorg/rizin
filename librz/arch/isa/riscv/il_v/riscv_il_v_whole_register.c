// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "riscv_il_v.h"
#include "riscv_il_v_base.h"
#include "riscv_il_v_element_processor.h"
#include "riscv_il_core_loop.h"

#include "analysis_private.h"
#include "capstone.h"
#include "../riscv_il_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

/**
 * \file
 * Instructions that treat physical vector registers as raw bit strings: the
 * whole-register moves vmv<n>r.v, the mask-register logical instructions
 * vm<op>.mm, the mask scans to a scalar, vcpop.m and vfirst.m, and
 * vmsbf.m/vmsif.m/vmsof.m. None iterates over register groups at a
 * SEW-relative width, so none goes through the lanewise engine; element
 * structure is used only to compute which bits are written.
 */

static const char *const RVV_BIT_OFFSET = "_rvv_bit_offset";
static const char *const RVV_CHUNK = "_rvv_chunk";
static const char *const RVV_CHUNK_BEGIN = "_rvv_chunk_begin";
static const char *const RVV_CHUNK_END = "_rvv_chunk_end";
static const char *const RVV_DST = "_rvv_dst";
static const char *const RVV_ELEMENTS = "_rvv_elements";
static const char *const RVV_EVL = "_rvv_evl";
static const char *const RVV_I = "_rvv_i";
static const char *const RVV_LOCAL_LANE = "_rvv_local_lane";
static const char *const RVV_SEW = "_rvv_sew";
static const char *const RVV_VS2 = "_rvv_vs2";

static RzILOpBitVector *rvv_chunk_offset(void) {
	return VARL(RVV_BIT_OFFSET);
}

static RzILOpEffect *rvv_copy_whole_registers(int vd, int vs2, unsigned nregs) {
	RzILOpEffect *result = SETG(rvv_vreg_name(vd), VARG(rvv_vreg_name(vs2)));
	for (unsigned j = 1; j < nregs; j++) {
		result = SEQ2(result, SETG(rvv_vreg_name(vd + j), VARG(rvv_vreg_name(vs2 + j))));
	}
	return result;
}

static RzILOpEffect *rvv_copy_remaining_whole_registers(int vd, int vs2, unsigned nregs, ut32 xlen) {
	RzILOpEffect *result = NOP();
	for (unsigned chunk = 1; chunk < nregs; chunk++) {
		result = SEQ2(result, BRANCH(ULT(VARL(RVV_CHUNK), UN(xlen, chunk)), SETG(rvv_vreg_name(vd + chunk), VARG(rvv_vreg_name(vs2 + chunk))), NOP()));
	}
	return result;
}

static RzILOpEffect *rvv_lift_whole_move(RzAnalysis *analysis, cs_insn *insn, unsigned nregs) {
	cs_riscv *ri = &insn->detail->riscv;

	int vd = rvv_vreg_index(ri->operands[0].reg);
	int vs2 = rvv_vreg_index(ri->operands[1].reg);

	unsigned log2_nregs = nregs == 1 ? 0 : nregs == 2 ? 1
		: nregs == 4                              ? 2
							  : 3;
	if (!is_valid_base_for_group(vd, log2_nregs) || !is_valid_base_for_group(vs2, log2_nregs)) {
		return NOP();
	}
	RzILOpBitVector *value = rvv_elements_extract(RVV_VS2, rvv_chunk_offset(), RVV_SEW);
	RzILOpEffect *update = SETL(RVV_DST, rvv_elements_deposit(RVV_DST, value, rvv_chunk_offset(), RVV_SEW));
	RzILOpEffect *body = SEQ4(
		SETL(RVV_LOCAL_LANE, SUB(VARL(RVV_I), VARL(RVV_CHUNK_BEGIN))),
		SETL(RVV_BIT_OFFSET, MUL(UNSIGNED(RVV_VLEN, VARL(RVV_LOCAL_LANE)), rvv_elements_width(RVV_SEW))),
		update,
		riscv_il_increment_local(RVV_I, analysis->bits));
	RzILOpEffect *execute = SEQN(13,
		SETL(RVV_SEW, rvv_sew_xlen(analysis->bits)),
		SETL(RVV_ELEMENTS, rvv_elements_per_register(RVV_SEW, analysis->bits)),
		SETL(RVV_EVL, MUL(UN(analysis->bits, nregs), VARL(RVV_ELEMENTS))),
		SETL(RVV_CHUNK, DIV(VARG("vstart"), VARL(RVV_ELEMENTS))),
		SETL(RVV_CHUNK_BEGIN, MUL(VARL(RVV_CHUNK), VARL(RVV_ELEMENTS))),
		SETL(RVV_CHUNK_END, ADD(VARL(RVV_CHUNK_BEGIN), VARL(RVV_ELEMENTS))),
		SETL(RVV_I, VARG("vstart")),
		SETL(RVV_VS2, rvv_select_physical_register(vs2, nregs, RVV_CHUNK, analysis->bits)),
		SETL(RVV_DST, rvv_select_physical_register(vd, nregs, RVV_CHUNK, analysis->bits)),
		REPEAT(AND(ULT(VARL(RVV_I), VARL(RVV_EVL)), ULT(VARL(RVV_I), VARL(RVV_CHUNK_END))), body),
		BRANCH(ULT(VARG("vstart"), VARL(RVV_EVL)),
			rvv_commit_physical_register(vd, nregs, RVV_CHUNK, RVV_DST, analysis->bits), NOP()),
		rvv_copy_remaining_whole_registers(vd, vs2, nregs, analysis->bits),
		rvv_reset_vstart(analysis->bits));
	/* At vstart=0 this is a vtype-independent whole-register copy.  A nonzero
	 * vstart selects one partial SEW chunk; all later physical registers copy whole. */
	return BRANCH(IS_ZERO(VARG("vstart")),
		SEQ2(rvv_copy_whole_registers(vd, vs2, nregs), rvv_reset_vstart(analysis->bits)),
		execute);
}

DEFINE_RVV_LIFTER(vmv1r_v, rvv_lift_whole_move(analysis, insn, 1))
DEFINE_RVV_LIFTER(vmv2r_v, rvv_lift_whole_move(analysis, insn, 2))
DEFINE_RVV_LIFTER(vmv4r_v, rvv_lift_whole_move(analysis, insn, 4))
DEFINE_RVV_LIFTER(vmv8r_v, rvv_lift_whole_move(analysis, insn, 8))

/* ---------------------------- mask-register logical ---------------------------- */

static const char *const RVV_BIT_RANGE = "_rvv_bit_range";

typedef RzILOpBitVector *(*RvvMaskLogicalOp)(RzILOpBitVector *vs2, RzILOpBitVector *vs1);

static RzILOpBitVector *rvv_mask_and(RzILOpBitVector *vs2, RzILOpBitVector *vs1) {
	return LOGAND(vs2, vs1);
}

static RzILOpBitVector *rvv_mask_nand(RzILOpBitVector *vs2, RzILOpBitVector *vs1) {
	return LOGNOT(LOGAND(vs2, vs1));
}

static RzILOpBitVector *rvv_mask_andn(RzILOpBitVector *vs2, RzILOpBitVector *vs1) {
	return LOGAND(vs2, LOGNOT(vs1));
}

static RzILOpBitVector *rvv_mask_xor(RzILOpBitVector *vs2, RzILOpBitVector *vs1) {
	return LOGXOR(vs2, vs1);
}

static RzILOpBitVector *rvv_mask_or(RzILOpBitVector *vs2, RzILOpBitVector *vs1) {
	return LOGOR(vs2, vs1);
}

static RzILOpBitVector *rvv_mask_nor(RzILOpBitVector *vs2, RzILOpBitVector *vs1) {
	return LOGNOT(LOGOR(vs2, vs1));
}

static RzILOpBitVector *rvv_mask_orn(RzILOpBitVector *vs2, RzILOpBitVector *vs1) {
	return LOGOR(vs2, LOGNOT(vs1));
}

static RzILOpBitVector *rvv_mask_xnor(RzILOpBitVector *vs2, RzILOpBitVector *vs1) {
	return LOGNOT(LOGXOR(vs2, vs1));
}

/* Bits [start, end) set. Empty when start >= end; end = 0 shifts by VLEN, which gives 0. */
static RzILOpBitVector *rvv_bit_range(RzILOpBitVector *start, RzILOpBitVector *end) {
	return LOGAND(
		SHIFTR0(rz_il_all_ones(RVV_VLEN), SUB(UN(RVV_VLEN, RVV_VLEN), UNSIGNED(RVV_VLEN, end))),
		SHIFTL0(rz_il_all_ones(RVV_VLEN), UNSIGNED(RVV_VLEN, start)));
}

/**
 * vm<op>.mm vd, vs2, vs1: vd.mask[i] = op(vs2.mask[i], vs1.mask[i]) for i in
 * [vstart, vl). Element i is bit i of a single register, so the whole
 * operation is one register-wide expression blended into bits [vstart, vl).
 * Always unmasked; any register may be vd, vs2 or vs1, and overlap is harmless
 * because the right-hand side reads only pre-instruction values. Tail bits
 * are left undisturbed (allowed, since mask destinations are tail-agnostic).
 * The aliases vmmv/vmnot/vmclr/vmset decode with all three operands.
 */
static RzILOpEffect *rvv_lift_mask_logical(RzAnalysis *analysis, cs_insn *insn, RvvMaskLogicalOp op) {
	cs_riscv *ri = &insn->detail->riscv;
	const char *vd = rvv_vreg_name(rvv_vreg_index(ri->operands[0].reg));
	const char *vs2 = rvv_vreg_name(rvv_vreg_index(ri->operands[1].reg));
	const char *vs1 = rvv_vreg_name(rvv_vreg_index(ri->operands[2].reg));
	RzILOpEffect *write = SETG(vd,
		LOGOR(LOGAND(VARG(vd), LOGNOT(VARL(RVV_BIT_RANGE))),
			LOGAND(op(VARG(vs2), VARG(vs1)), VARL(RVV_BIT_RANGE))));
	return BRANCH(rvv_vtype_valid(analysis->bits),
		SEQ3(SETL(RVV_BIT_RANGE, rvv_bit_range(VARG("vstart"), VARG("vl"))),
			write,
			rvv_reset_vstart(analysis->bits)),
		NOP());
}

DEFINE_RVV_LIFTER(vmand_mm, rvv_lift_mask_logical(analysis, insn, rvv_mask_and))
DEFINE_RVV_LIFTER(vmnand_mm, rvv_lift_mask_logical(analysis, insn, rvv_mask_nand))
DEFINE_RVV_LIFTER(vmandn_mm, rvv_lift_mask_logical(analysis, insn, rvv_mask_andn))
DEFINE_RVV_LIFTER(vmxor_mm, rvv_lift_mask_logical(analysis, insn, rvv_mask_xor))
DEFINE_RVV_LIFTER(vmor_mm, rvv_lift_mask_logical(analysis, insn, rvv_mask_or))
DEFINE_RVV_LIFTER(vmnor_mm, rvv_lift_mask_logical(analysis, insn, rvv_mask_nor))
DEFINE_RVV_LIFTER(vmorn_mm, rvv_lift_mask_logical(analysis, insn, rvv_mask_orn))
DEFINE_RVV_LIFTER(vmxnor_mm, rvv_lift_mask_logical(analysis, insn, rvv_mask_xnor))

/* ---------------------------- mask scans to a scalar ---------------------------- */

static const char *const RVV_RESULT = "_rvv_result";

/* vcpop.m, vfirst.m and vmsbf/vmsif/vmsof.m raise an illegal-instruction
 * exception when vstart != 0, so vstart is already 0 whenever they execute and
 * needs no reset. */
static RzILOpBool *rvv_mask_scan_legal(ut32 xlen) {
	return AND(rvv_vtype_valid(xlen), IS_ZERO(VARG("vstart")));
}

/* Bit _rvv_elem_index of vs2, ANDed with the same bit of v0 when masked. */
static RzILOpBitVector *rvv_active_mask_bit(const char *vs2, bool masked) {
	RzILOpBitVector *bit = rvv_mask_bit(vs2);
	return masked ? LOGAND(bit, rvv_mask_bit("v0")) : bit;
}

/**
 * Shared shape of vcpop.m and vfirst.m: rd, vs2[, v0.t]. vs2 is a single mask
 * register, so elements are bits and there is nothing to page. With rd = x0
 * the result is discarded and only the legality check remains.
 */
static RzILOpEffect *rvv_lift_mask_scan(RzAnalysis *analysis, cs_insn *insn,
	RzILOpEffect *(*scan)(const char *vs2, bool masked, ut32 xlen)) {
	cs_riscv *ri = &insn->detail->riscv;
	if (ri->operands[0].reg == RISCV_REG_X0) {
		return BRANCH(rvv_mask_scan_legal(analysis->bits), NOP(), NOP());
	}
	const char *vs2 = rvv_vreg_name(rvv_vreg_index(ri->operands[1].reg));
	return BRANCH(rvv_mask_scan_legal(analysis->bits),
		SEQ2(scan(vs2, rvv_has_mask_operand(ri, 2), analysis->bits),
			riscv_il_set_reg(ri->operands[0].reg, VARL(RVV_RESULT))),
		NOP());
}

/* vcpop.m: _rvv_result = number of active set bits of vs2 in [0, vl). */
static RzILOpEffect *rvv_count_set_bits(const char *vs2, bool masked, ut32 xlen) {
	return SEQ3(
		SETL(RVV_ELEM_INDEX, UN(xlen, 0)),
		SETL(RVV_RESULT, UN(xlen, 0)),
		REPEAT(ULT(VARL(RVV_ELEM_INDEX), VARG("vl")),
			SEQ2(SETL(RVV_RESULT, ADD(VARL(RVV_RESULT), UNSIGNED(xlen, rvv_active_mask_bit(vs2, masked)))),
				riscv_il_increment_local(RVV_ELEM_INDEX, xlen))));
}

/* vfirst.m: _rvv_result = index of the first active set bit of vs2 in [0, vl),
 * or -1 if there is none. The loop stops at the first hit. */
static RzILOpEffect *rvv_find_first_set_bit(const char *vs2, bool masked, ut32 xlen) {
	return SEQ3(
		SETL(RVV_ELEM_INDEX, UN(xlen, 0)),
		SETL(RVV_RESULT, SN(xlen, -1)),
		REPEAT(AND(ULT(VARL(RVV_ELEM_INDEX), VARG("vl")), EQ(VARL(RVV_RESULT), SN(xlen, -1))),
			SEQ2(BRANCH(NON_ZERO(rvv_active_mask_bit(vs2, masked)),
				     SETL(RVV_RESULT, VARL(RVV_ELEM_INDEX)), NOP()),
				riscv_il_increment_local(RVV_ELEM_INDEX, xlen))));
}

DEFINE_RVV_LIFTER(vcpop_m, rvv_lift_mask_scan(analysis, insn, rvv_count_set_bits))
DEFINE_RVV_LIFTER(vfirst_m, rvv_lift_mask_scan(analysis, insn, rvv_find_first_set_bit))

/* ------------------------ set before / including / only first ------------------------ */

static const char *const RVV_ACTIVE = "_rvv_active";
static const char *const RVV_FIRST = "_rvv_first";

/* Each op maps _rvv_first (only the first active set bit of vs2, or 0 when
 * there is none) to the full result register; rvv_lift_mask_set_first keeps
 * only its active bits. */
typedef RzILOpBitVector *(*RvvSetFirstOp)(void);

/* Bits below the first set bit; all ones when there is none (0 - 1). */
static RzILOpBitVector *rvv_set_before_first(void) {
	return SUB(VARL(RVV_FIRST), UN(RVV_VLEN, 1));
}

static RzILOpBitVector *rvv_set_including_first(void) {
	return LOGOR(SUB(VARL(RVV_FIRST), UN(RVV_VLEN, 1)), VARL(RVV_FIRST));
}

static RzILOpBitVector *rvv_set_only_first(void) {
	return VARL(RVV_FIRST);
}

/**
 * vmsbf.m / vmsif.m / vmsof.m vd, vs2[, v0.t]. The state the spec carries
 * across elements ("a set bit has been seen") reduces to the first active set
 * bit, which s & -s isolates, so the whole instruction is one register-wide
 * expression with no loop. Only active bits [0, vl) of vd are written;
 * masked-off and tail bits are left undisturbed (both agnostic for a mask
 * destination). vd overlapping vs2, or v0 when masked, is reserved; both are
 * known at lift time. vstart must be 0, so it needs no reset.
 */
static RzILOpEffect *rvv_lift_mask_set_first(RzAnalysis *analysis, cs_insn *insn, RvvSetFirstOp op) {
	cs_riscv *ri = &insn->detail->riscv;
	int vd = rvv_vreg_index(ri->operands[0].reg);
	int vs2 = rvv_vreg_index(ri->operands[1].reg);
	bool masked = rvv_has_mask_operand(ri, 2);
	if (vd == vs2 || (masked && vd == 0)) {
		return NOP();
	}
	const char *dst = rvv_vreg_name(vd);
	RzILOpBitVector *active = rvv_bit_range(UN(analysis->bits, 0), VARG("vl"));
	if (masked) {
		active = LOGAND(active, VARG("v0"));
	}
	RzILOpEffect *write = SETG(dst,
		LOGOR(LOGAND(VARG(dst), LOGNOT(VARL(RVV_ACTIVE))),
			LOGAND(op(), VARL(RVV_ACTIVE))));
	return BRANCH(rvv_mask_scan_legal(analysis->bits),
		SEQ4(SETL(RVV_ACTIVE, active),
			SETL(RVV_FIRST, LOGAND(VARG(rvv_vreg_name(vs2)), VARL(RVV_ACTIVE))),
			SETL(RVV_FIRST, LOGAND(VARL(RVV_FIRST), NEG(VARL(RVV_FIRST)))),
			write),
		NOP());
}

DEFINE_RVV_LIFTER(vmsbf_m, rvv_lift_mask_set_first(analysis, insn, rvv_set_before_first))
DEFINE_RVV_LIFTER(vmsif_m, rvv_lift_mask_set_first(analysis, insn, rvv_set_including_first))
DEFINE_RVV_LIFTER(vmsof_m, rvv_lift_mask_set_first(analysis, insn, rvv_set_only_first))
