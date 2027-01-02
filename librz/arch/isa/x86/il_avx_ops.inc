// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file il_avx_ops.inc
 *
 * Contains the RzIL implementations for VEX-encoded 128-bit and 256-bit AVX /
 * AVX2 packed integer, bitwise, move, compare, shuffle, broadcast, shift, and
 * YMM state instructions.
 *
 * VEX 128-bit register-destination instructions zero bits [255:128] of the
 * corresponding bound 256-bit YMM register. EVEX/512-bit ZMM encodings and
 * 16-bit mode return NULL.
 *
 * References:
 *  - Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 2
 */

#include "common.h"
#include <rz_il/rz_il_opbuilder_begin.h>

#define X86_YMM_BITS               256
#define X86_AVX_LANE_BITS          128
#define X86_AVX_LANE_BYTES         (X86_AVX_LANE_BITS / BITS_PER_BYTE)
#define X86_AVX_QWORD_BITS         64
#define X86_AVX_QWORD_BYTES        (X86_AVX_QWORD_BITS / BITS_PER_BYTE)
#define X86_AVX_MAX_QWORDS         (X86_YMM_BITS / X86_AVX_QWORD_BITS)
#define X86_AVX_PSHUFD_LANES       4
#define X86_AVX_PSHUFD_HALF_LANES  2
#define X86_AVX_PSHUFD_SEL_BITS    2
#define X86_AVX_PSHUFD_SEL_MASK    0x3
#define X86_AVX_PSHUFB_HALF_MASK   0x07
#define X86_AVX_PSHUFB_HI_HALF_BIT 0x08
#define X86_AVX_BYTE_BIT_SHIFT     3
#define X86_AVX_ALIGNR_MAX_BYTES   32
#define X86_AVX_REGS_64            16
#define X86_AVX_REGS_32            8

/**
 * \brief Check whether \p ins is a VEX-encoded instruction in 32-bit or 64-bit mode.
 */
static bool x86_il_avx_is_vex(const X86ILIns *ins, int bits) {
	return bits >= 32 && ins->structure->encoding == ZYDIS_INSTRUCTION_ENCODING_VEX;
}

/**
 * \brief Return the bit width (`128` or `256`) of a bound XMM/YMM register operand, or `0`.
 */
static ut32 x86_il_avx_reg_width(X86Op op, int bits) {
	if (x86_il_is_bound_xmm_reg(op, bits)) {
		return X86_AVX_LANE_BITS;
	}
	if (op.type == X86_OP_REG) {
		X86Reg max_ymm = bits == 64 ? X86_REG_YMM15 : X86_REG_YMM7;
		if (op.reg.value >= X86_REG_YMM0 && op.reg.value <= max_ymm) {
			return X86_YMM_BITS;
		}
	}
	return 0;
}

/**
 * \brief Check whether \p op is a bound XMM/YMM register of width \p vec_bits or a memory operand.
 */
static bool x86_il_avx_is_vec_op(X86Op op, ut32 vec_bits, int bits) {
	if (op.type == X86_OP_REG) {
		return x86_il_avx_reg_width(op, bits) == vec_bits;
	}
	return op.type == X86_OP_MEM && (ut32)op.size * BITS_PER_BYTE == vec_bits;
}

/**
 * \brief Extract a 64-bit or 128-bit sub-lane \p idx of width \p lane_bits from local variable \p name.
 */
static RzILOpBitVector *x86_il_avx_extract_sub(const char *name, ut32 idx, ut32 lane_bits) {
	if (idx == 0) {
		return CAST(lane_bits, IL_FALSE, VARLP(name));
	}
	return CAST(lane_bits, IL_FALSE, SHIFTR0(VARLP(name), U8((ut8)(idx * lane_bits))));
}

/**
 * \brief Wrap \p body in `let` bindings splitting \p val into `n_qwords` (2 or 4) 64-bit chunks.
 */
static RzILOpBitVector *x86_il_avx_let_qwords(const char *vec_name, const char *const qnames[X86_AVX_MAX_QWORDS],
	ut32 n_qwords, RZ_OWN RZ_NONNULL RzILOpBitVector *val, RZ_OWN RZ_NONNULL RzILOpBitVector *body) {
	RzILOpBitVector *res = body;
	for (ut32 q = n_qwords; q > 0; q--) {
		ut32 idx = q - 1;
		res = LET(qnames[idx], x86_il_avx_extract_sub(vec_name, idx, X86_AVX_QWORD_BITS), res);
	}
	return LET(vec_name, val, res);
}

/**
 * \brief Reassemble 2 (128-bit) or 4 (256-bit) 64-bit chunk expressions into one vector.
 */
static RzILOpBitVector *x86_il_avx_join_qwords(RzILOpBitVector *q[X86_AVX_MAX_QWORDS], ut32 n_qwords) {
	RzILOpBitVector *lo = APPEND(q[1], q[0]);
	if (n_qwords == 2) {
		return lo;
	}
	RzILOpBitVector *hi = APPEND(q[3], q[2]);
	return APPEND(hi, lo);
}

/**
 * \brief Read a 128-bit or 256-bit VEX register or memory operand as a bitvector.
 */
static RzILOpBitVector *x86_il_get_vex_vec_op(X86Op op, ut32 vec_bits, int bits, ut64 pc) {
	if (op.type == X86_OP_REG) {
		return x86_il_get_reg_bits(op.reg.value, bits, pc);
	}
	return LOADW(vec_bits, x86_il_get_memaddr_bits(op.mem, bits, pc));
}

/**
 * \brief Write a 128-bit or 256-bit VEX result into register \p reg.
 *
 * VEX 128-bit writes zero bits [255:128] of the backing YMM register.
 */
static RzILOpEffect *x86_il_set_vex_vec_reg(X86Reg reg, RZ_OWN RZ_NONNULL RzILOpBitVector *val, ut32 vec_bits, int bits) {
	if (vec_bits == X86_AVX_LANE_BITS) {
		X86Reg ymm = X86_REG_YMM0 + (reg - X86_REG_XMM0);
		return x86_il_set_reg_bits(ymm, UNSIGNED(X86_YMM_BITS, val), bits);
	}
	return x86_il_set_reg_bits(reg, val, bits);
}

/**
 * \brief Write a 128-bit or 256-bit VEX result into a register or memory operand \p op.
 */
static RzILOpEffect *x86_il_set_vex_vec_op(X86Op op, RZ_OWN RZ_NONNULL RzILOpBitVector *val, ut32 vec_bits, int bits, ut64 pc) {
	if (op.type == X86_OP_REG) {
		return x86_il_set_vex_vec_reg(op.reg.value, val, vec_bits, bits);
	}
	return x86_il_set_mem_bits(op.mem, val, bits, pc);
}

/**
 * \brief Validate a VEX instruction with a bound XMM/YMM destination register
 * and return its vector width (`128` or `256`), or `0` on mismatch.
 */
static ut32 x86_il_avx_dst_width(const X86ILIns *ins, const RzAnalysis *analysis) {
	if (!x86_il_avx_is_vex(ins, analysis->bits)) {
		return 0;
	}
	return x86_il_avx_reg_width(ins->operands[0], analysis->bits);
}

/* Vector moves: VMOVDQA, VMOVDQU, VMOVAPS, VMOVAPD, VMOVUPS, VMOVUPD, VMOVNTDQ, VMOVNTDQA */

/**
 * VMOVDQA, VMOVDQU, VMOVAPS, VMOVAPD, VMOVUPS, VMOVUPD, VMOVNTDQ, VMOVNTDQA
 * Move 128-bit or 256-bit packed data between XMM/YMM registers and memory.
 */
IL_LIFTER(vex_mov_vec) {
	if (!x86_il_avx_is_vex(ins, analysis->bits)) {
		return NULL;
	}
	int bits = analysis->bits;
	ut32 vec_bits = x86_il_avx_reg_width(ins->operands[0], bits);
	if (!vec_bits) {
		vec_bits = x86_il_avx_reg_width(ins->operands[1], bits);
	}
	if (!vec_bits ||
		!x86_il_avx_is_vec_op(ins->operands[0], vec_bits, bits) ||
		!x86_il_avx_is_vec_op(ins->operands[1], vec_bits, bits)) {
		return NULL;
	}
	RzILOpBitVector *src = x86_il_get_vex_vec_op(ins->operands[1], vec_bits, bits, pc);
	return x86_il_set_vex_vec_op(ins->operands[0], src, vec_bits, bits, pc);
}

/* Scalar integer moves: VMOVD, VMOVQ */

/**
 * \brief Lift VEX `VMOVD` (32-bit) and `VMOVQ` (64-bit) between XMM and GPR/memory/XMM.
 */
static RzILOpEffect *x86_il_vex_mov_scalar(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 elem_bits) {
	if (!x86_il_avx_is_vex(ins, analysis->bits)) {
		return NULL;
	}
	int bits = analysis->bits;
	X86Op dst = ins->operands[0];
	X86Op src = ins->operands[1];
	if (x86_il_is_bound_xmm_reg(dst, bits)) {
		RzILOpBitVector *val = x86_il_is_bound_xmm_reg(src, bits)
			? CAST(elem_bits, IL_FALSE, x86_il_get_reg_bits(src.reg.value, bits, pc))
			: x86_il_get_operand_bits(src, bits, pc, 0, ins);
		X86Reg ymm = X86_REG_YMM0 + (dst.reg.value - X86_REG_XMM0);
		return x86_il_set_reg_bits(ymm, UNSIGNED(X86_YMM_BITS, val), bits);
	}
	if (!x86_il_is_bound_xmm_reg(src, bits)) {
		return NULL;
	}
	RzILOpBitVector *val = CAST(elem_bits, IL_FALSE, x86_il_get_reg_bits(src.reg.value, bits, pc));
	return x86_il_set_operand_bits(dst, val, bits, pc);
}

/**
 * VMOVD
 * Move doubleword between XMM register and r/m32 (zero-extending to 256-bit YMM on XMM dest).
 */
IL_LIFTER(vmovd) {
	return x86_il_vex_mov_scalar(ins, pc, analysis, 32);
}

/**
 * VMOVQ
 * Move quadword between XMM register and r/m64 or XMM (zero-extending to 256-bit YMM on XMM dest).
 */
IL_LIFTER(vmovq) {
	return x86_il_vex_mov_scalar(ins, pc, analysis, 64);
}

/* 3-operand VEX bitwise operations (128-bit and 256-bit) */

typedef enum {
	X86_AVX_BIT_XOR,
	X86_AVX_BIT_AND,
	X86_AVX_BIT_ANDN,
	X86_AVX_BIT_OR,
} X86AvxBitwiseKind;

/**
 * \brief Lift 3-operand VEX packed bitwise operations (`XOR`, `AND`, `ANDN`, `OR`).
 */
static RzILOpEffect *x86_il_vex_bitwise(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, X86AvxBitwiseKind kind) {
	ut32 vec_bits = x86_il_avx_dst_width(ins, analysis);
	if (!vec_bits ||
		!x86_il_avx_is_vec_op(ins->operands[1], vec_bits, analysis->bits) ||
		!x86_il_avx_is_vec_op(ins->operands[2], vec_bits, analysis->bits)) {
		return NULL;
	}
	RzILOpBitVector *s1 = x86_il_get_vex_vec_op(ins->operands[1], vec_bits, analysis->bits, pc);
	RzILOpBitVector *s2 = x86_il_get_vex_vec_op(ins->operands[2], vec_bits, analysis->bits, pc);
	RzILOpBitVector *res;
	switch (kind) {
	case X86_AVX_BIT_XOR:
		res = LOGXOR(s1, s2);
		break;
	case X86_AVX_BIT_AND:
		res = LOGAND(s1, s2);
		break;
	case X86_AVX_BIT_ANDN:
		res = LOGAND(LOGNOT(s1), s2);
		break;
	default:
		res = LOGOR(s1, s2);
		break;
	}
	return x86_il_set_vex_vec_reg(ins->operands[0].reg.value, res, vec_bits, analysis->bits);
}

/**
 * VPXOR, VXORPS, VXORPD
 * Bitwise logical XOR of 128-bit or 256-bit VEX operands.
 */
IL_LIFTER(vex_xor) {
	return x86_il_vex_bitwise(ins, pc, analysis, X86_AVX_BIT_XOR);
}

/**
 * VPAND, VANDPS, VANDPD
 * Bitwise logical AND of 128-bit or 256-bit VEX operands.
 */
IL_LIFTER(vex_and) {
	return x86_il_vex_bitwise(ins, pc, analysis, X86_AVX_BIT_AND);
}

/**
 * VPANDN, VANDNPS, VANDNPD
 * Bitwise logical AND NOT (`(~src1) & src2`) of 128-bit or 256-bit VEX operands.
 */
IL_LIFTER(vex_andn) {
	return x86_il_vex_bitwise(ins, pc, analysis, X86_AVX_BIT_ANDN);
}

/**
 * VPOR, VORPS, VORPD
 * Bitwise logical OR of 128-bit or 256-bit VEX operands.
 */
IL_LIFTER(vex_or) {
	return x86_il_vex_bitwise(ins, pc, analysis, X86_AVX_BIT_OR);
}

/* Packed integer arithmetic: VPADD{B,W,D,Q}, VPSUB{B,W,D,Q} */

/**
 * \brief Lift 3-operand VEX lane-wise packed integer addition or subtraction.
 */
static RzILOpEffect *x86_il_vex_packed_arith(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 lane_bits, bool is_sub) {
	ut32 vec_bits = x86_il_avx_dst_width(ins, analysis);
	if (!vec_bits ||
		!x86_il_avx_is_vec_op(ins->operands[1], vec_bits, analysis->bits) ||
		!x86_il_avx_is_vec_op(ins->operands[2], vec_bits, analysis->bits)) {
		return NULL;
	}
	static const char *const s1_q[X86_AVX_MAX_QWORDS] = { "_s1_0", "_s1_1", "_s1_2", "_s1_3" };
	static const char *const s2_q[X86_AVX_MAX_QWORDS] = { "_s2_0", "_s2_1", "_s2_2", "_s2_3" };
	ut32 n_qwords = vec_bits / X86_AVX_QWORD_BITS;
	RzILOpBitVector *q[X86_AVX_MAX_QWORDS] = { 0 };
	RzILOpBitVector *s1 = x86_il_get_vex_vec_op(ins->operands[1], vec_bits, analysis->bits, pc);
	RzILOpBitVector *s2 = x86_il_get_vex_vec_op(ins->operands[2], vec_bits, analysis->bits, pc);
	RzILOpBitVector *val;
	if (lane_bits == X86_AVX_QWORD_BITS) {
		for (ut32 c = 0; c < n_qwords; c++) {
			RzILOpBitVector *l1 = x86_il_avx_extract_sub("_s1", c, X86_AVX_QWORD_BITS);
			RzILOpBitVector *l2 = x86_il_avx_extract_sub("_s2", c, X86_AVX_QWORD_BITS);
			q[c] = is_sub ? SUB(l1, l2) : ADD(l1, l2);
		}
		val = LET("_s1", s1, LET("_s2", s2, x86_il_avx_join_qwords(q, n_qwords)));
	} else {
		ut32 lanes_per_q = X86_AVX_QWORD_BITS / lane_bits;
		for (ut32 c = 0; c < n_qwords; c++) {
			RzILOpBitVector *acc = NULL;
			for (ut32 i = 0; i < lanes_per_q; i++) {
				RzILOpBitVector *l1 = x86_il_extract_lane64(s1_q[c], i, lane_bits);
				RzILOpBitVector *l2 = x86_il_extract_lane64(s2_q[c], i, lane_bits);
				RzILOpBitVector *res = is_sub ? SUB(l1, l2) : ADD(l1, l2);
				acc = acc ? APPEND(res, acc) : res;
			}
			q[c] = acc;
		}
		val = x86_il_avx_let_qwords("_s1", s1_q, n_qwords, s1,
			x86_il_avx_let_qwords("_s2", s2_q, n_qwords, s2, x86_il_avx_join_qwords(q, n_qwords)));
	}
	return x86_il_set_vex_vec_reg(ins->operands[0].reg.value, val, vec_bits, analysis->bits);
}

/**
 * VPADDB
 * Packed byte integer addition (16 or 32 x 8-bit lanes).
 */
IL_LIFTER(vpaddb) {
	return x86_il_vex_packed_arith(ins, pc, analysis, 8, false);
}

/**
 * VPADDW
 * Packed word integer addition (8 or 16 x 16-bit lanes).
 */
IL_LIFTER(vpaddw) {
	return x86_il_vex_packed_arith(ins, pc, analysis, 16, false);
}

/**
 * VPADDD
 * Packed doubleword integer addition (4 or 8 x 32-bit lanes).
 */
IL_LIFTER(vpaddd) {
	return x86_il_vex_packed_arith(ins, pc, analysis, 32, false);
}

/**
 * VPADDQ
 * Packed quadword integer addition (2 or 4 x 64-bit lanes).
 */
IL_LIFTER(vpaddq) {
	return x86_il_vex_packed_arith(ins, pc, analysis, 64, false);
}

/**
 * VPSUBB
 * Packed byte integer subtraction (16 or 32 x 8-bit lanes).
 */
IL_LIFTER(vpsubb) {
	return x86_il_vex_packed_arith(ins, pc, analysis, 8, true);
}

/**
 * VPSUBW
 * Packed word integer subtraction (8 or 16 x 16-bit lanes).
 */
IL_LIFTER(vpsubw) {
	return x86_il_vex_packed_arith(ins, pc, analysis, 16, true);
}

/**
 * VPSUBD
 * Packed doubleword integer subtraction (4 or 8 x 32-bit lanes).
 */
IL_LIFTER(vpsubd) {
	return x86_il_vex_packed_arith(ins, pc, analysis, 32, true);
}

/**
 * VPSUBQ
 * Packed quadword integer subtraction (2 or 4 x 64-bit lanes).
 */
IL_LIFTER(vpsubq) {
	return x86_il_vex_packed_arith(ins, pc, analysis, 64, true);
}

/* Packed integer comparisons: VPCMPEQ{B,W,D,Q}, VPCMPGT{B,W,D,Q} */

/**
 * \brief Lift 3-operand VEX lane-wise packed integer comparison (`EQ` or signed `GT`).
 */
static RzILOpEffect *x86_il_vex_packed_cmp(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 lane_bits, bool is_gt) {
	ut32 vec_bits = x86_il_avx_dst_width(ins, analysis);
	if (!vec_bits ||
		!x86_il_avx_is_vec_op(ins->operands[1], vec_bits, analysis->bits) ||
		!x86_il_avx_is_vec_op(ins->operands[2], vec_bits, analysis->bits)) {
		return NULL;
	}
	static const char *const s1_q[X86_AVX_MAX_QWORDS] = { "_s1_0", "_s1_1", "_s1_2", "_s1_3" };
	static const char *const s2_q[X86_AVX_MAX_QWORDS] = { "_s2_0", "_s2_1", "_s2_2", "_s2_3" };
	ut32 n_qwords = vec_bits / X86_AVX_QWORD_BITS;
	RzILOpBitVector *q[X86_AVX_MAX_QWORDS] = { 0 };
	RzILOpBitVector *s1 = x86_il_get_vex_vec_op(ins->operands[1], vec_bits, analysis->bits, pc);
	RzILOpBitVector *s2 = x86_il_get_vex_vec_op(ins->operands[2], vec_bits, analysis->bits, pc);
	RzILOpBitVector *val;
	if (lane_bits == X86_AVX_QWORD_BITS) {
		for (ut32 c = 0; c < n_qwords; c++) {
			RzILOpBitVector *l1 = x86_il_avx_extract_sub("_s1", c, X86_AVX_QWORD_BITS);
			RzILOpBitVector *l2 = x86_il_avx_extract_sub("_s2", c, X86_AVX_QWORD_BITS);
			RzILOpBool *cond = is_gt ? SGT(l1, l2) : EQ(l1, l2);
			q[c] = ITE(cond, SN(X86_AVX_QWORD_BITS, -1), UN(X86_AVX_QWORD_BITS, 0));
		}
		val = LET("_s1", s1, LET("_s2", s2, x86_il_avx_join_qwords(q, n_qwords)));
	} else {
		ut32 lanes_per_q = X86_AVX_QWORD_BITS / lane_bits;
		for (ut32 c = 0; c < n_qwords; c++) {
			RzILOpBitVector *acc = NULL;
			for (ut32 i = 0; i < lanes_per_q; i++) {
				RzILOpBitVector *l1 = x86_il_extract_lane64(s1_q[c], i, lane_bits);
				RzILOpBitVector *l2 = x86_il_extract_lane64(s2_q[c], i, lane_bits);
				RzILOpBool *cond = is_gt ? SGT(l1, l2) : EQ(l1, l2);
				RzILOpBitVector *res = ITE(cond, SN(lane_bits, -1), UN(lane_bits, 0));
				acc = acc ? APPEND(res, acc) : res;
			}
			q[c] = acc;
		}
		val = x86_il_avx_let_qwords("_s1", s1_q, n_qwords, s1,
			x86_il_avx_let_qwords("_s2", s2_q, n_qwords, s2, x86_il_avx_join_qwords(q, n_qwords)));
	}
	return x86_il_set_vex_vec_reg(ins->operands[0].reg.value, val, vec_bits, analysis->bits);
}

/**
 * VPCMPEQB
 * Compare packed bytes for equality.
 */
IL_LIFTER(vpcmpeqb) {
	return x86_il_vex_packed_cmp(ins, pc, analysis, 8, false);
}

/**
 * VPCMPEQW
 * Compare packed words for equality.
 */
IL_LIFTER(vpcmpeqw) {
	return x86_il_vex_packed_cmp(ins, pc, analysis, 16, false);
}

/**
 * VPCMPEQD
 * Compare packed doublewords for equality.
 */
IL_LIFTER(vpcmpeqd) {
	return x86_il_vex_packed_cmp(ins, pc, analysis, 32, false);
}

/**
 * VPCMPEQQ
 * Compare packed quadwords for equality.
 */
IL_LIFTER(vpcmpeqq) {
	return x86_il_vex_packed_cmp(ins, pc, analysis, 64, false);
}

/**
 * VPCMPGTB
 * Compare packed signed bytes for greater-than.
 */
IL_LIFTER(vpcmpgtb) {
	return x86_il_vex_packed_cmp(ins, pc, analysis, 8, true);
}

/**
 * VPCMPGTW
 * Compare packed signed words for greater-than.
 */
IL_LIFTER(vpcmpgtw) {
	return x86_il_vex_packed_cmp(ins, pc, analysis, 16, true);
}

/**
 * VPCMPGTD
 * Compare packed signed doublewords for greater-than.
 */
IL_LIFTER(vpcmpgtd) {
	return x86_il_vex_packed_cmp(ins, pc, analysis, 32, true);
}

/**
 * VPCMPGTQ
 * Compare packed signed quadwords for greater-than.
 */
IL_LIFTER(vpcmpgtq) {
	return x86_il_vex_packed_cmp(ins, pc, analysis, 64, true);
}

/**
 * VPMOVMSKB
 * Extract MSB of each byte lane from an XMM (16-bit mask) or YMM (32-bit mask)
 * register into a 32-bit or 64-bit general-purpose register.
 */
IL_LIFTER(vpmovmskb) {
	if (!x86_il_avx_is_vex(ins, analysis->bits)) {
		return NULL;
	}
	int bits = analysis->bits;
	X86Op dst = ins->operands[0];
	ut32 vec_bits = x86_il_avx_reg_width(ins->operands[1], bits);
	if (!vec_bits || dst.type != X86_OP_REG) {
		return NULL;
	}
	static const char *const src_q[X86_AVX_MAX_QWORDS] = { "_s_0", "_s_1", "_s_2", "_s_3" };
	ut32 lanes = vec_bits / BITS_PER_BYTE;
	ut32 n_qwords = vec_bits / X86_AVX_QWORD_BITS;
	RzILOpBitVector *acc = NULL;
	for (ut32 c = 0; c < n_qwords; c++) {
		for (ut32 i = 0; i < X86_AVX_QWORD_BYTES; i++) {
			RzILOpBitVector *bit = BOOL_TO_BV(MSB(x86_il_extract_lane64(src_q[c], i, 8)), 1);
			acc = acc ? APPEND(bit, acc) : bit;
		}
	}
	RzILOpBitVector *src = x86_il_get_vex_vec_op(ins->operands[1], vec_bits, bits, pc);
	RzILOpBitVector *mask = x86_il_avx_let_qwords("_src", src_q, n_qwords, src, acc);
	ut32 dst_bits = dst.size * BITS_PER_BYTE;
	if (dst_bits != lanes) {
		mask = UNSIGNED(dst_bits, mask);
	}
	return x86_il_set_reg_bits(dst.reg.value, mask, bits);
}

/**
 * VPTEST
 * Logical compare setting ZF = ((src2 & src1) == 0), CF = ((src2 & ~src1) == 0),
 * and clearing AF, OF, PF, SF.
 */
IL_LIFTER(vptest) {
	ut32 vec_bits = x86_il_avx_dst_width(ins, analysis);
	if (!vec_bits || !x86_il_avx_is_vec_op(ins->operands[1], vec_bits, analysis->bits)) {
		return NULL;
	}
	int bits = analysis->bits;
	RzILOpBitVector *s1 = x86_il_get_vex_vec_op(ins->operands[0], vec_bits, bits, pc);
	RzILOpBitVector *s2 = x86_il_get_vex_vec_op(ins->operands[1], vec_bits, bits, pc);
	return SEQ8(
		SETL("_s1", s1),
		SETL("_s2", s2),
		SETG(EFLAGS(ZF), IS_ZERO(LOGAND(VARL("_s2"), VARL("_s1")))),
		SETG(EFLAGS(CF), IS_ZERO(LOGAND(VARL("_s2"), LOGNOT(VARL("_s1"))))),
		SETG(EFLAGS(AF), IL_FALSE),
		SETG(EFLAGS(OF), IL_FALSE),
		SETG(EFLAGS(PF), IL_FALSE),
		SETG(EFLAGS(SF), IL_FALSE));
}

/* Shuffles, align, broadcasts (in-lane 128-bit semantics for 256-bit AVX2) */

/**
 * VPSHUFD
 * Shuffle packed doublewords within each 128-bit lane using 8-bit immediate selector.
 */
IL_LIFTER(vpshufd) {
	ut32 vec_bits = x86_il_avx_dst_width(ins, analysis);
	if (!vec_bits ||
		!x86_il_avx_is_vec_op(ins->operands[1], vec_bits, analysis->bits) ||
		ins->operands[2].type != X86_OP_IMM) {
		return NULL;
	}
	static const char *const src_q[X86_AVX_MAX_QWORDS] = { "_s_0", "_s_1", "_s_2", "_s_3" };
	int bits = analysis->bits;
	ut8 order = (ut8)ins->operands[2].imm.value.u;
	ut32 halves = vec_bits / X86_AVX_LANE_BITS;
	ut32 n_qwords = vec_bits / X86_AVX_QWORD_BITS;
	RzILOpBitVector *q[X86_AVX_MAX_QWORDS] = { 0 };
	for (ut32 h = 0; h < halves; h++) {
		ut32 base_q = h * 2;
		RzILOpBitVector *lanes[X86_AVX_PSHUFD_LANES];
		for (ut32 i = 0; i < X86_AVX_PSHUFD_LANES; i++) {
			ut32 sel = (order >> (X86_AVX_PSHUFD_SEL_BITS * i)) & X86_AVX_PSHUFD_SEL_MASK;
			const char *qname = src_q[base_q + (sel < X86_AVX_PSHUFD_HALF_LANES ? 0 : 1)];
			lanes[i] = x86_il_extract_lane64(qname, sel & 1, 32);
		}
		q[base_q] = APPEND(lanes[1], lanes[0]);
		q[base_q + 1] = APPEND(lanes[3], lanes[2]);
	}
	RzILOpBitVector *src = x86_il_get_vex_vec_op(ins->operands[1], vec_bits, bits, pc);
	RzILOpBitVector *val = x86_il_avx_let_qwords("_src", src_q, n_qwords, src,
		x86_il_avx_join_qwords(q, n_qwords));
	return x86_il_set_vex_vec_reg(ins->operands[0].reg.value, val, vec_bits, bits);
}

/**
 * VPSHUFB
 * Shuffle packed bytes independently within each 128-bit lane using control mask bytes.
 */
IL_LIFTER(vpshufb) {
	ut32 vec_bits = x86_il_avx_dst_width(ins, analysis);
	if (!vec_bits ||
		!x86_il_avx_is_vec_op(ins->operands[1], vec_bits, analysis->bits) ||
		!x86_il_avx_is_vec_op(ins->operands[2], vec_bits, analysis->bits)) {
		return NULL;
	}
	static const char *const s1_q[X86_AVX_MAX_QWORDS] = { "_s1_0", "_s1_1", "_s1_2", "_s1_3" };
	static const char *const s2_q[X86_AVX_MAX_QWORDS] = { "_s2_0", "_s2_1", "_s2_2", "_s2_3" };
	ut32 halves = vec_bits / X86_AVX_LANE_BITS;
	ut32 n_qwords = vec_bits / X86_AVX_QWORD_BITS;
	RzILOpBitVector *q[X86_AVX_MAX_QWORDS] = { 0 };
	for (ut32 h = 0; h < halves; h++) {
		const char *dlo = s1_q[h * 2];
		const char *dhi = s1_q[h * 2 + 1];
		for (ut32 sub = 0; sub < 2; sub++) {
			ut32 c = h * 2 + sub;
			RzILOpBitVector *acc = NULL;
			for (ut32 i = 0; i < X86_AVX_QWORD_BYTES; i++) {
				RzILOpBitVector *ctrl = x86_il_extract_lane64(s2_q[c], i, 8);
				RzILOpBitVector *data_half = ITE(NON_ZERO(LOGAND(VARLP("_c"), U8(X86_AVX_PSHUFB_HI_HALF_BIT))),
					VARLP(dhi), VARLP(dlo));
				RzILOpBitVector *shift = SHIFTL0(LOGAND(VARLP("_c"), U8(X86_AVX_PSHUFB_HALF_MASK)),
					U8(X86_AVX_BYTE_BIT_SHIFT));
				RzILOpBitVector *picked = CAST(8, IL_FALSE, SHIFTR0(data_half, shift));
				RzILOpBitVector *byte_val = LET("_c", ctrl, ITE(MSB(VARLP("_c")), U8(0x00), picked));
				acc = acc ? APPEND(byte_val, acc) : byte_val;
			}
			q[c] = acc;
		}
	}
	RzILOpBitVector *s1 = x86_il_get_vex_vec_op(ins->operands[1], vec_bits, analysis->bits, pc);
	RzILOpBitVector *s2 = x86_il_get_vex_vec_op(ins->operands[2], vec_bits, analysis->bits, pc);
	RzILOpBitVector *val = x86_il_avx_let_qwords("_s1", s1_q, n_qwords, s1,
		x86_il_avx_let_qwords("_s2", s2_q, n_qwords, s2, x86_il_avx_join_qwords(q, n_qwords)));
	return x86_il_set_vex_vec_reg(ins->operands[0].reg.value, val, vec_bits, analysis->bits);
}

/**
 * VPALIGNR
 * Concatenate pairs of 128-bit lanes (`src1:src2`) and shift right by `imm8` bytes.
 */
IL_LIFTER(vpalignr) {
	ut32 vec_bits = x86_il_avx_dst_width(ins, analysis);
	if (!vec_bits ||
		!x86_il_avx_is_vec_op(ins->operands[1], vec_bits, analysis->bits) ||
		!x86_il_avx_is_vec_op(ins->operands[2], vec_bits, analysis->bits) ||
		ins->operands[3].type != X86_OP_IMM) {
		return NULL;
	}
	ut8 imm = (ut8)ins->operands[3].imm.value.u;
	if (imm >= X86_AVX_ALIGNR_MAX_BYTES) {
		return x86_il_set_vex_vec_reg(ins->operands[0].reg.value, UN(vec_bits, 0), vec_bits, analysis->bits);
	}
	ut32 halves = vec_bits / X86_AVX_LANE_BITS;
	RzILOpBitVector *acc = NULL;
	for (ut32 h = 0; h < halves; h++) {
		RzILOpBitVector *s1_lane = halves == 1 ? VARLP("_s1") : x86_il_avx_extract_sub("_s1", h, X86_AVX_LANE_BITS);
		RzILOpBitVector *s2_lane = halves == 1 ? VARLP("_s2") : x86_il_avx_extract_sub("_s2", h, X86_AVX_LANE_BITS);
		RzILOpBitVector *cat = APPEND(s1_lane, s2_lane);
		RzILOpBitVector *shifted = imm ? SHIFTR0(cat, U8((ut8)(imm * BITS_PER_BYTE))) : cat;
		RzILOpBitVector *res = CAST(X86_AVX_LANE_BITS, IL_FALSE, shifted);
		acc = acc ? APPEND(res, acc) : res;
	}
	RzILOpBitVector *s1 = x86_il_get_vex_vec_op(ins->operands[1], vec_bits, analysis->bits, pc);
	RzILOpBitVector *s2 = x86_il_get_vex_vec_op(ins->operands[2], vec_bits, analysis->bits, pc);
	RzILOpBitVector *val = LET("_s1", s1, LET("_s2", s2, acc));
	return x86_il_set_vex_vec_reg(ins->operands[0].reg.value, val, vec_bits, analysis->bits);
}

/**
 * \brief Lift VEX `VPBROADCAST{B,W,D,Q}` from low element of an XMM register or memory.
 */
static RzILOpEffect *x86_il_vex_broadcast(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 elem_bits) {
	ut32 vec_bits = x86_il_avx_dst_width(ins, analysis);
	if (!vec_bits || !x86_il_is_scalar_xmm_op(ins->operands[1], analysis->bits)) {
		return NULL;
	}
	int bits = analysis->bits;
	X86Op src = ins->operands[1];
	RzILOpBitVector *elem = src.type == X86_OP_REG
		? CAST(elem_bits, IL_FALSE, x86_il_get_reg_bits(src.reg.value, bits, pc))
		: LOADW(elem_bits, x86_il_get_memaddr_bits(src.mem, bits, pc));
	static const char *const bcast_vars[] = { "_b0", "_b1", "_b2", "_b3", "_b4" };
	RzILOpBitVector *cur = elem;
	for (ut32 w = elem_bits, step = 0; w < vec_bits; w *= 2, step++) {
		const char *vname = bcast_vars[step];
		cur = LET(vname, cur, APPEND(VARLP(vname), VARLP(vname)));
	}
	return x86_il_set_vex_vec_reg(ins->operands[0].reg.value, cur, vec_bits, bits);
}

/**
 * VPBROADCASTB
 * Broadcast low byte to all 16 or 32 byte lanes.
 */
IL_LIFTER(vpbroadcastb) {
	return x86_il_vex_broadcast(ins, pc, analysis, 8);
}

/**
 * VPBROADCASTW
 * Broadcast low word to all 8 or 16 word lanes.
 */
IL_LIFTER(vpbroadcastw) {
	return x86_il_vex_broadcast(ins, pc, analysis, 16);
}

/**
 * VPBROADCASTD
 * Broadcast low doubleword to all 4 or 8 doubleword lanes.
 */
IL_LIFTER(vpbroadcastd) {
	return x86_il_vex_broadcast(ins, pc, analysis, 32);
}

/**
 * VPBROADCASTQ
 * Broadcast low quadword to all 2 or 4 quadword lanes.
 */
IL_LIFTER(vpbroadcastq) {
	return x86_il_vex_broadcast(ins, pc, analysis, 64);
}

/* Packed shifts: VPSLL{W,D,Q}, VPSRL{W,D,Q}, VPSRA{W,D}, VPSLLDQ, VPSRLDQ */

typedef enum {
	X86_AVX_SHIFT_SHL,
	X86_AVX_SHIFT_SHR,
	X86_AVX_SHIFT_SAR,
} X86AvxShiftKind;

/**
 * \brief Apply a single-lane shift (`SHL`, `SHR`, or `SAR` without duplicating \p lane).
 */
static RzILOpBitVector *x86_il_avx_shift_lane(RZ_OWN RZ_NONNULL RzILOpBitVector *lane,
	RZ_OWN RZ_NONNULL RzILOpBitVector *cnt, X86AvxShiftKind kind) {
	if (kind == X86_AVX_SHIFT_SHL) {
		return SHIFTL0(lane, cnt);
	}
	if (kind == X86_AVX_SHIFT_SHR) {
		return SHIFTR0(lane, cnt);
	}
	return LET("_l", lane, SHIFTRA(VARLP("_l"), cnt));
}

/**
 * \brief Lift VEX lane-wise packed shifts with immediate or 128-bit register/memory count.
 */
static RzILOpEffect *x86_il_vex_packed_shift(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, ut32 lane_bits, X86AvxShiftKind kind) {
	ut32 vec_bits = x86_il_avx_dst_width(ins, analysis);
	if (!vec_bits || !x86_il_avx_is_vec_op(ins->operands[1], vec_bits, analysis->bits)) {
		return NULL;
	}
	int bits = analysis->bits;
	X86Op cnt_op = ins->operands[2];
	bool is_imm = cnt_op.type == X86_OP_IMM;
	ut8 imm_cnt = 0;
	RzILOpBitVector *cnt_expr = NULL;
	if (is_imm) {
		ut8 imm = (ut8)cnt_op.imm.value.u;
		if (imm >= lane_bits && kind != X86_AVX_SHIFT_SAR) {
			return x86_il_set_vex_vec_reg(ins->operands[0].reg.value, UN(vec_bits, 0), vec_bits, bits);
		}
		imm_cnt = imm >= lane_bits ? (ut8)lane_bits : imm;
	} else {
		if (!x86_il_avx_is_vec_op(cnt_op, X86_AVX_LANE_BITS, bits)) {
			return NULL;
		}
		RzILOpBitVector *raw = CAST(64, IL_FALSE, x86_il_get_vex_vec_op(cnt_op, X86_AVX_LANE_BITS, bits, pc));
		cnt_expr = LET("_c64", raw,
			ITE(UGE(VARLP("_c64"), U64(lane_bits)), U8((ut8)lane_bits), CAST(8, IL_FALSE, VARLP("_c64"))));
	}
	static const char *const s1_q[X86_AVX_MAX_QWORDS] = { "_s1_0", "_s1_1", "_s1_2", "_s1_3" };
	ut32 n_qwords = vec_bits / X86_AVX_QWORD_BITS;
	RzILOpBitVector *q[X86_AVX_MAX_QWORDS] = { 0 };
	if (lane_bits == X86_AVX_QWORD_BITS) {
		for (ut32 c = 0; c < n_qwords; c++) {
			RzILOpBitVector *lane = x86_il_avx_extract_sub("_s1", c, X86_AVX_QWORD_BITS);
			q[c] = x86_il_avx_shift_lane(lane, is_imm ? U8(imm_cnt) : VARLP("_cnt"), kind);
		}
	} else {
		ut32 lanes_per_q = X86_AVX_QWORD_BITS / lane_bits;
		for (ut32 c = 0; c < n_qwords; c++) {
			RzILOpBitVector *acc = NULL;
			for (ut32 i = 0; i < lanes_per_q; i++) {
				RzILOpBitVector *lane = x86_il_extract_lane64(s1_q[c], i, lane_bits);
				RzILOpBitVector *res = x86_il_avx_shift_lane(lane, is_imm ? U8(imm_cnt) : VARLP("_cnt"), kind);
				acc = acc ? APPEND(res, acc) : res;
			}
			q[c] = acc;
		}
	}
	RzILOpBitVector *body = x86_il_avx_join_qwords(q, n_qwords);
	if (!is_imm) {
		body = LET("_cnt", cnt_expr, body);
	}
	RzILOpBitVector *s1 = x86_il_get_vex_vec_op(ins->operands[1], vec_bits, bits, pc);
	RzILOpBitVector *val = lane_bits == X86_AVX_QWORD_BITS
		? LET("_s1", s1, body)
		: x86_il_avx_let_qwords("_s1", s1_q, n_qwords, s1, body);
	return x86_il_set_vex_vec_reg(ins->operands[0].reg.value, val, vec_bits, bits);
}

/**
 * VPSLLW
 * Shift packed words left logical.
 */
IL_LIFTER(vpsllw) {
	return x86_il_vex_packed_shift(ins, pc, analysis, 16, X86_AVX_SHIFT_SHL);
}

/**
 * VPSLLD
 * Shift packed doublewords left logical.
 */
IL_LIFTER(vpslld) {
	return x86_il_vex_packed_shift(ins, pc, analysis, 32, X86_AVX_SHIFT_SHL);
}

/**
 * VPSLLQ
 * Shift packed quadwords left logical.
 */
IL_LIFTER(vpsllq) {
	return x86_il_vex_packed_shift(ins, pc, analysis, 64, X86_AVX_SHIFT_SHL);
}

/**
 * VPSRLW
 * Shift packed words right logical.
 */
IL_LIFTER(vpsrlw) {
	return x86_il_vex_packed_shift(ins, pc, analysis, 16, X86_AVX_SHIFT_SHR);
}

/**
 * VPSRLD
 * Shift packed doublewords right logical.
 */
IL_LIFTER(vpsrld) {
	return x86_il_vex_packed_shift(ins, pc, analysis, 32, X86_AVX_SHIFT_SHR);
}

/**
 * VPSRLQ
 * Shift packed quadwords right logical.
 */
IL_LIFTER(vpsrlq) {
	return x86_il_vex_packed_shift(ins, pc, analysis, 64, X86_AVX_SHIFT_SHR);
}

/**
 * VPSRAW
 * Shift packed signed words right arithmetic.
 */
IL_LIFTER(vpsraw) {
	return x86_il_vex_packed_shift(ins, pc, analysis, 16, X86_AVX_SHIFT_SAR);
}

/**
 * VPSRAD
 * Shift packed signed doublewords right arithmetic.
 */
IL_LIFTER(vpsrad) {
	return x86_il_vex_packed_shift(ins, pc, analysis, 32, X86_AVX_SHIFT_SAR);
}

/**
 * \brief Lift VEX in-lane 128-bit byte shift (`VPSLLDQ`, `VPSRLDQ`).
 */
static RzILOpEffect *x86_il_vex_byte_shift(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, bool is_right) {
	ut32 vec_bits = x86_il_avx_dst_width(ins, analysis);
	if (!vec_bits ||
		!x86_il_avx_is_vec_op(ins->operands[1], vec_bits, analysis->bits) ||
		ins->operands[2].type != X86_OP_IMM) {
		return NULL;
	}
	int bits = analysis->bits;
	ut8 count = (ut8)ins->operands[2].imm.value.u;
	if (count >= X86_AVX_LANE_BYTES) {
		return x86_il_set_vex_vec_reg(ins->operands[0].reg.value, UN(vec_bits, 0), vec_bits, bits);
	}
	ut8 bit_shift = (ut8)(count * BITS_PER_BYTE);
	ut32 halves = vec_bits / X86_AVX_LANE_BITS;
	RzILOpBitVector *acc = NULL;
	for (ut32 h = 0; h < halves; h++) {
		RzILOpBitVector *lane = halves == 1 ? VARLP("_src") : x86_il_avx_extract_sub("_src", h, X86_AVX_LANE_BITS);
		RzILOpBitVector *shifted = is_right ? SHIFTR0(lane, U8(bit_shift)) : SHIFTL0(lane, U8(bit_shift));
		acc = acc ? APPEND(shifted, acc) : shifted;
	}
	RzILOpBitVector *src = x86_il_get_vex_vec_op(ins->operands[1], vec_bits, bits, pc);
	RzILOpBitVector *val = LET("_src", src, acc);
	return x86_il_set_vex_vec_reg(ins->operands[0].reg.value, val, vec_bits, bits);
}

/**
 * VPSLLDQ
 * Shift each 128-bit lane left by `imm8` bytes.
 */
IL_LIFTER(vpslldq) {
	return x86_il_vex_byte_shift(ins, pc, analysis, false);
}

/**
 * VPSRLDQ
 * Shift each 128-bit lane right by `imm8` bytes.
 */
IL_LIFTER(vpsrldq) {
	return x86_il_vex_byte_shift(ins, pc, analysis, true);
}

/* YMM state management: VZEROUPPER, VZEROALL */

/**
 * \brief Zero the upper 128 bits (`VZEROUPPER`) or all 256 bits (`VZEROALL`) of all bound YMM registers.
 */
static RzILOpEffect *x86_il_vex_zero_ymm(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, bool upper_only) {
	if (!x86_il_avx_is_vex(ins, analysis->bits)) {
		return NULL;
	}
	int bits = analysis->bits;
	ut32 count = bits == 64 ? X86_AVX_REGS_64 : X86_AVX_REGS_32;
	RzILOpEffect *eff = NULL;
	for (ut32 i = 0; i < count; i++) {
		X86Reg ymm = X86_REG_YMM0 + i;
		RzILOpBitVector *val = upper_only
			? UNSIGNED(X86_YMM_BITS, CAST(X86_AVX_LANE_BITS, IL_FALSE, x86_il_get_reg_bits(ymm, bits, pc)))
			: UN(X86_YMM_BITS, 0);
		RzILOpEffect *step = x86_il_set_reg_bits(ymm, val, bits);
		eff = eff ? SEQ2(eff, step) : step;
	}
	return eff;
}

/**
 * VZEROUPPER
 * Zero bits [255:128] of all bound YMM registers while preserving bits [127:0].
 */
IL_LIFTER(vzeroupper) {
	return x86_il_vex_zero_ymm(ins, pc, analysis, true);
}

/**
 * VZEROALL
 * Zero all 256 bits of all bound YMM registers.
 */
IL_LIFTER(vzeroall) {
	return x86_il_vex_zero_ymm(ins, pc, analysis, false);
}

#undef X86_AVX_REGS_32
#undef X86_AVX_REGS_64
#undef X86_AVX_ALIGNR_MAX_BYTES
#undef X86_AVX_BYTE_BIT_SHIFT
#undef X86_AVX_PSHUFB_HI_HALF_BIT
#undef X86_AVX_PSHUFB_HALF_MASK
#undef X86_AVX_PSHUFD_SEL_MASK
#undef X86_AVX_PSHUFD_SEL_BITS
#undef X86_AVX_PSHUFD_HALF_LANES
#undef X86_AVX_PSHUFD_LANES
#undef X86_AVX_MAX_QWORDS
#undef X86_AVX_QWORD_BYTES
#undef X86_AVX_QWORD_BITS
#undef X86_AVX_LANE_BYTES
#undef X86_AVX_LANE_BITS
#undef X86_YMM_BITS

#include <rz_il/rz_il_opbuilder_end.h>
