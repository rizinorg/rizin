// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#ifndef RISCV_IL_BASE_H
#define RISCV_IL_BASE_H

#include <riscv.h>
#include <rz_types.h>
#include <rz_analysis.h>

#include <librz/arch/p/analysis/analysis_riscv_cs.h>

#include "riscv_il_reg_names.h"

#include <rz_il/rz_il_opbuilder_begin.h>

static inline RzILOpBitVector *riscv_il_get_reg(ut32 bits, uint32_t reg) {
	return reg != RISCV_REG_X0 ? VARG(riscv_integer_reg_name(reg)) : UN(bits, 0);
}

static inline RzILOpEffect *riscv_il_set_reg(uint32_t reg, RZ_OWN RZ_NONNULL RzILOpBitVector *value) {
	if (reg != RISCV_REG_X0) {
		return SETG(riscv_integer_reg_name(reg), value);
	}
	// assigning to x0 is a no-op, so the value will never be referenced in the IL tree
	rz_il_op_pure_free(value);
	return EMPTY();
}

/* 1 << (width - 1): the sign bit of a width-bit field held in a bits-wide
 * bitvector, which is also the field's signed minimum. width is owned and must
 * be bits wide. */
static inline RzILOpBitVector *riscv_il_sign_bit(RZ_OWN RzILOpBitVector *width, ut32 bits) {
	return SHIFTL0(UN(bits, 1), SUB(width, UN(bits, 1)));
}

/* amount & (width - 1): a shift amount reduced to the low log2(width) bits, for
 * a power-of-two width. amount and width are owned and must be bits wide. */
static inline RzILOpBitVector *riscv_il_shift_amount(RZ_OWN RzILOpBitVector *amount,
	RZ_OWN RzILOpBitVector *width, ut32 bits) {
	return LOGAND(amount, SUB(width, UN(bits, 1)));
}

/* local = local + 1, for a bits-wide local. */
static inline RzILOpEffect *riscv_il_increment_local(const char *local, ut32 bits) {
	return SETL(local, ADD(VARL(local), UN(bits, 1)));
}

#define DEFINE_LIFTER(name, decoder, result) \
	RzILOpEffect *rz_riscv_lift_##name(RZ_BORROW RZ_NONNULL RzAnalysis *analysis, \
		RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL cs_insn *insn, ut64 current_addr, size_t size) { \
		decoder(analysis, insn); \
		return riscv_il_set_reg(rd, result); \
	}

// linking jumps set a destination register and then set the PC
#define DEFINE_LIFTER_FOR_LINKING_JUMP(name, decoder, result, jmp_effect) \
	RzILOpEffect *rz_riscv_lift_##name(RZ_BORROW RZ_NONNULL RzAnalysis *analysis, \
		RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL cs_insn *insn, ut64 current_addr, size_t size) { \
		decoder(analysis, insn); \
		return SEQ2( \
			riscv_il_set_reg(rd, result), \
			jmp_effect); \
	}

// pre_effect, then rd = result (e.g. store-conditional: store first, then write success flag)
#define DEFINE_LIFTER_WITH_PRE_EFFECT(name, decoder, pre_effect, result) \
	RzILOpEffect *rz_riscv_lift_##name(RZ_BORROW RZ_NONNULL RzAnalysis *analysis, \
		RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL cs_insn *insn, ut64 current_addr, size_t size) { \
		decoder(analysis, insn); \
		return SEQ2( \
			pre_effect, \
			riscv_il_set_reg(rd, result)); \
	}

#define DEFINE_LIFTER_WITH_EFFECT(name, decoder, effect) \
	RzILOpEffect *rz_riscv_lift_##name(RZ_BORROW RZ_NONNULL RzAnalysis *analysis, \
		RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL cs_insn *insn, ut64 current_addr, size_t size) { \
		decoder(analysis, insn); \
		return effect; \
	}

// jumps do not have a destination register
#define DEFINE_LIFTER_FOR_JUMP DEFINE_LIFTER_WITH_EFFECT

#define DEFINE_ALIAS_LIFTER(alias, name) \
	RzILOpEffect *rz_riscv_lift_##alias(RZ_BORROW RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL cs_insn *insn, ut64 current_addr, size_t size) { \
		return rz_riscv_lift_##name(analysis, op, insn, current_addr, size); \
	}

#if RZ_CHECKS_LEVEL > 0
static inline bool riscv_il_require_op(RZ_NONNULL cs_insn *insn, ut64 current_addr, int idx, int type, const char *type_name) {
	if (type != RISCV_OP_INVALID && riscv_operand_is(insn, idx, type)) {
		return true;
	}
	return false;
}

static inline bool riscv_il_require_64_bit(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL cs_insn *insn) {
	if (rz_analysis_get_bits(analysis) == 64) {
		return true;
	}
	return false;
}

#define REQUIRE_OP(idx, t) \
	if (!riscv_il_require_op(insn, current_addr, idx, t, #t)) { \
		return NULL; \
	}

#define REQUIRE_64_BIT(analysis) \
	if (!riscv_il_require_64_bit(analysis, insn)) { \
		return NULL; \
	}

#define REQUIRE_2OPS(t0, t1) \
	REQUIRE_OP(0, t0); \
	REQUIRE_OP(1, t1)

#define REQUIRE_3OPS(t0, t1, t2) \
	REQUIRE_OP(0, t0); \
	REQUIRE_OP(1, t1); \
	REQUIRE_OP(2, t2)
#else
#define REQUIRE_OP(idx, t) \
	do { \
	} while (0)
#define REQUIRE_64_BIT(analysis) \
	do { \
	} while (0)
#define REQUIRE_2OPS(t0, t1) \
	do { \
	} while (0)
#define REQUIRE_3OPS(t0, t1, t2) \
	do { \
	} while (0)
#endif

// Decoders, every instruction defines how its own transformation of capstone operands to IL operands

#define DECODE_RD_RS_IMM(analysis, insn) \
	REQUIRE_3OPS(RISCV_OP_REG, RISCV_OP_REG, RISCV_OP_IMM); \
	uint32_t rd = riscv_reg_id(insn, 0); \
	RzILOpBitVector *rs = riscv_il_get_reg(rz_analysis_get_bits(analysis), riscv_reg_id(insn, 1)); \
	RzILOpBitVector *imm = SN(rz_analysis_get_bits(analysis), riscv_imm(insn, 2));

#define DECODE_RD_RS_RS(analysis, insn) \
	REQUIRE_3OPS(RISCV_OP_REG, RISCV_OP_REG, RISCV_OP_REG); \
	uint32_t rd = riscv_reg_id(insn, 0); \
	RzILOpBitVector *rs1 = riscv_il_get_reg(rz_analysis_get_bits(analysis), riscv_reg_id(insn, 1)); \
	RzILOpBitVector *rs2 = riscv_il_get_reg(rz_analysis_get_bits(analysis), riscv_reg_id(insn, 2));

#define DECODE_RS_IMM(analysis, insn) \
	REQUIRE_2OPS(RISCV_OP_REG, RISCV_OP_IMM); \
	RzILOpBitVector *rs = riscv_il_get_reg(rz_analysis_get_bits(analysis), riscv_reg_id(insn, 0)); \
	RzILOpBitVector *imm = SN(rz_analysis_get_bits(analysis), riscv_imm(insn, 1));

#define DECODE_RS_RS_IMM(analysis, insn) \
	REQUIRE_3OPS(RISCV_OP_REG, RISCV_OP_REG, RISCV_OP_IMM); \
	RzILOpBitVector *rs1 = riscv_il_get_reg(rz_analysis_get_bits(analysis), riscv_reg_id(insn, 0)); \
	RzILOpBitVector *rs2 = riscv_il_get_reg(rz_analysis_get_bits(analysis), riscv_reg_id(insn, 1)); \
	RzILOpBitVector *imm = SN(rz_analysis_get_bits(analysis), riscv_imm(insn, 2));

#define DECODE_RD_RS(analysis, insn) \
	REQUIRE_2OPS(RISCV_OP_REG, RISCV_OP_REG); \
	uint32_t rd = riscv_reg_id(insn, 0); \
	RzILOpBitVector *rs = riscv_il_get_reg(rz_analysis_get_bits(analysis), riscv_reg_id(insn, 1));

#define DECODE_IMM(analysis, insn) \
	REQUIRE_OP(0, RISCV_OP_IMM); \
	RzILOpBitVector *imm = SN(rz_analysis_get_bits(analysis), riscv_imm(insn, 0));

#define DECODE_RD_IMM(analysis, insn) \
	REQUIRE_2OPS(RISCV_OP_REG, RISCV_OP_IMM); \
	uint32_t rd = riscv_reg_id(insn, 0); \
	RzILOpBitVector *imm = SN(rz_analysis_get_bits(analysis), riscv_imm(insn, 1));

#define DECODE_RS_RS_IMM_MEM(analysis, insn) \
	REQUIRE_2OPS(RISCV_OP_REG, RISCV_OP_MEM); \
	const cs_riscv_op *mem = riscv_memory_operand(insn, 1); \
	RzILOpBitVector *rs1 = riscv_il_get_reg(rz_analysis_get_bits(analysis), riscv_reg_id(insn, 0)); \
	RzILOpBitVector *rs2 = riscv_il_get_reg(rz_analysis_get_bits(analysis), mem->mem.base); \
	RzILOpBitVector *imm = SN(rz_analysis_get_bits(analysis), mem->mem.disp);

#define DECODE_RD_RS_IMM_MEM(analysis, insn) \
	REQUIRE_2OPS(RISCV_OP_REG, RISCV_OP_MEM); \
	const cs_riscv_op *mem = riscv_memory_operand(insn, 1); \
	uint32_t rd = riscv_reg_id(insn, 0); \
	RzILOpBitVector *rs = riscv_il_get_reg(rz_analysis_get_bits(analysis), mem->mem.base); \
	RzILOpBitVector *imm = SN(rz_analysis_get_bits(analysis), mem->mem.disp);

// used for *w instructions in RV64 that truncate the operands to 32 bits then does the operation
#define DECODE_RD_RS_RS_TRUNCATE32(analysis, insn) \
	REQUIRE_64_BIT(analysis); \
	REQUIRE_3OPS(RISCV_OP_REG, RISCV_OP_REG, RISCV_OP_REG); \
	uint32_t rd = riscv_reg_id(insn, 0); \
	RzILOpBitVector *rs1 = CAST(32, IL_FALSE, riscv_il_get_reg(rz_analysis_get_bits(analysis), riscv_reg_id(insn, 1))); \
	RzILOpBitVector *rs2 = CAST(32, IL_FALSE, riscv_il_get_reg(rz_analysis_get_bits(analysis), riscv_reg_id(insn, 2)));

#define DECODE_RD_RS_IMM_TRUNCATE32(analysis, insn) \
	REQUIRE_64_BIT(analysis); \
	REQUIRE_3OPS(RISCV_OP_REG, RISCV_OP_REG, RISCV_OP_IMM); \
	uint32_t rd = riscv_reg_id(insn, 0); \
	RzILOpBitVector *rs = CAST(32, IL_FALSE, riscv_il_get_reg(rz_analysis_get_bits(analysis), riscv_reg_id(insn, 1))); \
	RzILOpBitVector *imm = SN(32, riscv_imm(insn, 2));

#define DECODE_RD_IMM_TRUNCATE32(analysis, insn) \
	REQUIRE_64_BIT(analysis); \
	REQUIRE_2OPS(RISCV_OP_REG, RISCV_OP_IMM); \
	uint32_t rd = riscv_reg_id(insn, 0); \
	RzILOpBitVector *imm = SN(32, riscv_imm(insn, 1));

#define DECODE_NONE(analysis, insn) \
	(void)analysis; \
	(void)insn;

#define USE_LIFTER(name, uppername) [RISCV_INS_##uppername] = rz_riscv_lift_##name

#include <rz_il/rz_il_opbuilder_end.h>

#endif // RISCV_IL_BASE_H
