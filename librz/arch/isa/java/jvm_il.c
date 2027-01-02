// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "jvm_il.h"

#include <rz_il/rz_il_opbuilder_begin.h>

#define JVM_WORD_BITS        32u
#define JVM_LONG_BITS        64u
#define JVM_BYTE_BITS        8u
#define JVM_SHORT_BITS       16u
#define JVM_SLOT_BYTES       4u
#define JVM_TWO_SLOT_BYTES   (JVM_SLOT_BYTES * 2u)
#define JVM_THREE_SLOT_BYTES (JVM_SLOT_BYTES * 3u)
#define JVM_INT_SHIFT_MASK   0x1fu
#define JVM_LONG_SHIFT_MASK  0x3fu

static const char *java_reg_bindings[] = {
	"sp",
	"fp",
	NULL
};

static RZ_OWN RzILOpEffect *jvm_push32(RZ_OWN RzILOpBitVector *val) {
	return SEQ2(
		SETG("sp", SUB(VARG("sp"), U32(JVM_SLOT_BYTES))),
		STOREW(VARG("sp"), val));
}

static RZ_OWN RzILOpEffect *jvm_push64(RZ_OWN RzILOpBitVector *val) {
	return SEQ2(
		SETG("sp", SUB(VARG("sp"), U32(JVM_TWO_SLOT_BYTES))),
		STOREW(VARG("sp"), val));
}

static RZ_OWN RzILOpBitVector *jvm_local_addr(ut32 idx) {
	return ADD(VARG("fp"), U32(idx * JVM_SLOT_BYTES));
}

static RZ_OWN RzILOpEffect *jvm_load32(ut32 idx) {
	return jvm_push32(LOADW(JVM_WORD_BITS, jvm_local_addr(idx)));
}

static RZ_OWN RzILOpEffect *jvm_load64(ut32 idx) {
	return jvm_push64(LOADW(JVM_LONG_BITS, jvm_local_addr(idx)));
}

static RZ_OWN RzILOpEffect *jvm_store32(ut32 idx) {
	return SEQ3(
		SETL("v", LOADW(JVM_WORD_BITS, VARG("sp"))),
		SETG("sp", ADD(VARG("sp"), U32(JVM_SLOT_BYTES))),
		STOREW(jvm_local_addr(idx), VARL("v")));
}

static RZ_OWN RzILOpEffect *jvm_store64(ut32 idx) {
	return SEQ3(
		SETL("v", LOADW(JVM_LONG_BITS, VARG("sp"))),
		SETG("sp", ADD(VARG("sp"), U32(JVM_TWO_SLOT_BYTES))),
		STOREW(jvm_local_addr(idx), VARL("v")));
}

static RZ_OWN RzILOpEffect *jvm_binop32(RZ_OWN RzILOpBitVector *res) {
	return SEQ4(
		SETL("b", LOADW(JVM_WORD_BITS, VARG("sp"))),
		SETL("a", LOADW(JVM_WORD_BITS, ADD(VARG("sp"), U32(JVM_SLOT_BYTES)))),
		SETG("sp", ADD(VARG("sp"), U32(JVM_SLOT_BYTES))),
		STOREW(VARG("sp"), res));
}

static RZ_OWN RzILOpEffect *jvm_divmod32(RZ_OWN RzILOpBitVector *res) {
	return SEQ3(
		SETL("b", LOADW(JVM_WORD_BITS, VARG("sp"))),
		SETL("a", LOADW(JVM_WORD_BITS, ADD(VARG("sp"), U32(JVM_SLOT_BYTES)))),
		BRANCH(
			IS_ZERO(VARL("b")),
			EMPTY(),
			SEQ2(
				SETG("sp", ADD(VARG("sp"), U32(JVM_SLOT_BYTES))),
				STOREW(VARG("sp"), res))));
}

static RZ_OWN RzILOpEffect *jvm_binop64(RZ_OWN RzILOpBitVector *res) {
	return SEQ4(
		SETL("b", LOADW(JVM_LONG_BITS, VARG("sp"))),
		SETL("a", LOADW(JVM_LONG_BITS, ADD(VARG("sp"), U32(JVM_TWO_SLOT_BYTES)))),
		SETG("sp", ADD(VARG("sp"), U32(JVM_TWO_SLOT_BYTES))),
		STOREW(VARG("sp"), res));
}

static RZ_OWN RzILOpEffect *jvm_divmod64(RZ_OWN RzILOpBitVector *res) {
	return SEQ3(
		SETL("b", LOADW(JVM_LONG_BITS, VARG("sp"))),
		SETL("a", LOADW(JVM_LONG_BITS, ADD(VARG("sp"), U32(JVM_TWO_SLOT_BYTES)))),
		BRANCH(
			IS_ZERO(VARL("b")),
			EMPTY(),
			SEQ2(
				SETG("sp", ADD(VARG("sp"), U32(JVM_TWO_SLOT_BYTES))),
				STOREW(VARG("sp"), res))));
}

static RZ_OWN RzILOpEffect *jvm_shift64(RZ_OWN RzILOpBitVector *res) {
	return SEQ4(
		SETL("b", LOADW(JVM_WORD_BITS, VARG("sp"))),
		SETL("a", LOADW(JVM_LONG_BITS, ADD(VARG("sp"), U32(JVM_SLOT_BYTES)))),
		SETG("sp", ADD(VARG("sp"), U32(JVM_SLOT_BYTES))),
		STOREW(VARG("sp"), res));
}

static RZ_OWN RzILOpEffect *jvm_unop32(RZ_OWN RzILOpBitVector *res) {
	return SEQ2(
		SETL("a", LOADW(JVM_WORD_BITS, VARG("sp"))),
		STOREW(VARG("sp"), res));
}

static RZ_OWN RzILOpEffect *jvm_unop64(RZ_OWN RzILOpBitVector *res) {
	return SEQ2(
		SETL("a", LOADW(JVM_LONG_BITS, VARG("sp"))),
		STOREW(VARG("sp"), res));
}

static RZ_OWN RzILOpEffect *jvm_branch_unop(RZ_OWN RzILOpBool *cond, ut32 target) {
	return SEQ3(
		SETL("a", LOADW(JVM_WORD_BITS, VARG("sp"))),
		SETG("sp", ADD(VARG("sp"), U32(JVM_SLOT_BYTES))),
		BRANCH(cond, JMP(U32(target)), EMPTY()));
}

static RZ_OWN RzILOpEffect *jvm_branch_binop(RZ_OWN RzILOpBool *cond, ut32 target) {
	return SEQ4(
		SETL("b", LOADW(JVM_WORD_BITS, VARG("sp"))),
		SETL("a", LOADW(JVM_WORD_BITS, ADD(VARG("sp"), U32(JVM_SLOT_BYTES)))),
		SETG("sp", ADD(VARG("sp"), U32(JVM_TWO_SLOT_BYTES))),
		BRANCH(cond, JMP(U32(target)), EMPTY()));
}

static inline ut32 jvm_branch_target(const Bytecode *bc) {
	return (ut32)(bc->pc + (st64)bc->args[0]);
}

/**
 * \brief Lift a decoded JVM bytecode instruction to RzIL
 *
 * Models the JVM operand stack on descending 32-bit `sp` and local variable
 * slots at `fp + index * 4` (with 64-bit `long` occupying two contiguous
 * big-endian slots). Heap, object, array, floating-point, and invocation
 * instructions are left unmodeled and return NULL.
 *
 * \param bc Decoded JVM bytecode instruction
 * \return Newly allocated RzILOpEffect, or NULL if unmodeled
 */
RZ_IPI RZ_NULLABLE RZ_OWN RzILOpEffect *rz_java_il_op(RZ_NONNULL const Bytecode *bc) {
	rz_return_val_if_fail(bc, NULL);

	switch (bc->opcode) {
	case BYTECODE_00_NOP:
		return NOP();
	case BYTECODE_01_ACONST_NULL:
		return jvm_push32(U32(0));
	case BYTECODE_02_ICONST_M1:
		return jvm_push32(S32(-1));
	case BYTECODE_03_ICONST_0:
	case BYTECODE_04_ICONST_1:
	case BYTECODE_05_ICONST_2:
	case BYTECODE_06_ICONST_3:
	case BYTECODE_07_ICONST_4:
	case BYTECODE_08_ICONST_5:
		return jvm_push32(U32(bc->opcode - BYTECODE_03_ICONST_0));
	case BYTECODE_09_LCONST_0:
		return jvm_push64(U64(0));
	case BYTECODE_0A_LCONST_1:
		return jvm_push64(U64(1));
	case BYTECODE_10_BIPUSH:
		return jvm_push32(S32((st32)(st8)(ut8)bc->args[0]));
	case BYTECODE_11_SIPUSH:
		return jvm_push32(S32((st32)(st16)(ut16)bc->args[0]));

	case BYTECODE_15_ILOAD:
	case BYTECODE_19_ALOAD:
		return jvm_load32((ut32)bc->args[0]);
	case BYTECODE_16_LLOAD:
		return jvm_load64((ut32)bc->args[0]);
	case BYTECODE_1A_ILOAD_0:
	case BYTECODE_1B_ILOAD_1:
	case BYTECODE_1C_ILOAD_2:
	case BYTECODE_1D_ILOAD_3:
		return jvm_load32(bc->opcode - BYTECODE_1A_ILOAD_0);
	case BYTECODE_1E_LLOAD_0:
	case BYTECODE_1F_LLOAD_1:
	case BYTECODE_20_LLOAD_2:
	case BYTECODE_21_LLOAD_3:
		return jvm_load64(bc->opcode - BYTECODE_1E_LLOAD_0);
	case BYTECODE_2A_ALOAD_0:
	case BYTECODE_2B_ALOAD_1:
	case BYTECODE_2C_ALOAD_2:
	case BYTECODE_2D_ALOAD_3:
		return jvm_load32(bc->opcode - BYTECODE_2A_ALOAD_0);

	case BYTECODE_36_ISTORE:
	case BYTECODE_3A_ASTORE:
		return jvm_store32((ut32)bc->args[0]);
	case BYTECODE_37_LSTORE:
		return jvm_store64((ut32)bc->args[0]);
	case BYTECODE_3B_ISTORE_0:
	case BYTECODE_3C_ISTORE_1:
	case BYTECODE_3D_ISTORE_2:
	case BYTECODE_3E_ISTORE_3:
		return jvm_store32(bc->opcode - BYTECODE_3B_ISTORE_0);
	case BYTECODE_3F_LSTORE_0:
	case BYTECODE_40_LSTORE_1:
	case BYTECODE_41_LSTORE_2:
	case BYTECODE_42_LSTORE_3:
		return jvm_store64(bc->opcode - BYTECODE_3F_LSTORE_0);
	case BYTECODE_4B_ASTORE_0:
	case BYTECODE_4C_ASTORE_1:
	case BYTECODE_4D_ASTORE_2:
	case BYTECODE_4E_ASTORE_3:
		return jvm_store32(bc->opcode - BYTECODE_4B_ASTORE_0);

	case BYTECODE_57_POP:
		return SETG("sp", ADD(VARG("sp"), U32(JVM_SLOT_BYTES)));
	case BYTECODE_58_POP2:
		return SETG("sp", ADD(VARG("sp"), U32(JVM_TWO_SLOT_BYTES)));
	case BYTECODE_59_DUP:
		return SEQ3(
			SETL("v1", LOADW(JVM_WORD_BITS, VARG("sp"))),
			SETG("sp", SUB(VARG("sp"), U32(JVM_SLOT_BYTES))),
			STOREW(VARG("sp"), VARL("v1")));
	case BYTECODE_5A_DUP_X1:
		return SEQ6(
			SETL("v1", LOADW(JVM_WORD_BITS, VARG("sp"))),
			SETL("v2", LOADW(JVM_WORD_BITS, ADD(VARG("sp"), U32(JVM_SLOT_BYTES)))),
			SETG("sp", SUB(VARG("sp"), U32(JVM_SLOT_BYTES))),
			STOREW(VARG("sp"), VARL("v1")),
			STOREW(ADD(VARG("sp"), U32(JVM_SLOT_BYTES)), VARL("v2")),
			STOREW(ADD(VARG("sp"), U32(JVM_TWO_SLOT_BYTES)), VARL("v1")));
	case BYTECODE_5C_DUP2:
		return SEQ3(
			SETL("v", LOADW(JVM_LONG_BITS, VARG("sp"))),
			SETG("sp", SUB(VARG("sp"), U32(JVM_TWO_SLOT_BYTES))),
			STOREW(VARG("sp"), VARL("v")));
	case BYTECODE_5F_SWAP:
		return SEQ4(
			SETL("v1", LOADW(JVM_WORD_BITS, VARG("sp"))),
			SETL("v2", LOADW(JVM_WORD_BITS, ADD(VARG("sp"), U32(JVM_SLOT_BYTES)))),
			STOREW(VARG("sp"), VARL("v2")),
			STOREW(ADD(VARG("sp"), U32(JVM_SLOT_BYTES)), VARL("v1")));

	case BYTECODE_60_IADD:
		return jvm_binop32(ADD(VARL("a"), VARL("b")));
	case BYTECODE_61_LADD:
		return jvm_binop64(ADD(VARL("a"), VARL("b")));
	case BYTECODE_64_ISUB:
		return jvm_binop32(SUB(VARL("a"), VARL("b")));
	case BYTECODE_65_LSUB:
		return jvm_binop64(SUB(VARL("a"), VARL("b")));
	case BYTECODE_68_IMUL:
		return jvm_binop32(MUL(VARL("a"), VARL("b")));
	case BYTECODE_69_LMUL:
		return jvm_binop64(MUL(VARL("a"), VARL("b")));
	case BYTECODE_6C_IDIV:
		return jvm_divmod32(SDIV(VARL("a"), VARL("b")));
	case BYTECODE_6D_LDIV:
		return jvm_divmod64(SDIV(VARL("a"), VARL("b")));
	case BYTECODE_70_IREM:
		// JVMS §6.5 irem: a - (a / b) * b (remainder takes dividend's sign, unlike rz_bv_smod for a > 0, b < 0)
		return jvm_divmod32(SUB(VARL("a"), MUL(SDIV(VARL("a"), VARL("b")), VARL("b"))));
	case BYTECODE_71_LREM:
		// JVMS §6.5 lrem: a - (a / b) * b
		return jvm_divmod64(SUB(VARL("a"), MUL(SDIV(VARL("a"), VARL("b")), VARL("b"))));
	case BYTECODE_74_INEG:
		return jvm_unop32(NEG(VARL("a")));
	case BYTECODE_75_LNEG:
		return jvm_unop64(NEG(VARL("a")));
	case BYTECODE_78_ISHL:
		return jvm_binop32(SHIFTL0(VARL("a"), LOGAND(VARL("b"), U32(JVM_INT_SHIFT_MASK))));
	case BYTECODE_79_LSHL:
		return jvm_shift64(SHIFTL0(VARL("a"), LOGAND(VARL("b"), U32(JVM_LONG_SHIFT_MASK))));
	case BYTECODE_7A_ISHR:
		return jvm_binop32(SHIFTRA(VARL("a"), LOGAND(VARL("b"), U32(JVM_INT_SHIFT_MASK))));
	case BYTECODE_7B_LSHR:
		return jvm_shift64(SHIFTRA(VARL("a"), LOGAND(VARL("b"), U32(JVM_LONG_SHIFT_MASK))));
	case BYTECODE_7C_IUSHR:
		return jvm_binop32(SHIFTR0(VARL("a"), LOGAND(VARL("b"), U32(JVM_INT_SHIFT_MASK))));
	case BYTECODE_7D_LUSHR:
		return jvm_shift64(SHIFTR0(VARL("a"), LOGAND(VARL("b"), U32(JVM_LONG_SHIFT_MASK))));
	case BYTECODE_7E_IAND:
		return jvm_binop32(LOGAND(VARL("a"), VARL("b")));
	case BYTECODE_7F_LAND:
		return jvm_binop64(LOGAND(VARL("a"), VARL("b")));
	case BYTECODE_80_IOR:
		return jvm_binop32(LOGOR(VARL("a"), VARL("b")));
	case BYTECODE_81_LOR:
		return jvm_binop64(LOGOR(VARL("a"), VARL("b")));
	case BYTECODE_82_IXOR:
		return jvm_binop32(LOGXOR(VARL("a"), VARL("b")));
	case BYTECODE_83_LXOR:
		return jvm_binop64(LOGXOR(VARL("a"), VARL("b")));
	case BYTECODE_84_IINC: {
		ut32 idx = (ut32)bc->args[0];
		st32 delta = (st32)(st8)(ut8)bc->args[1];
		return SEQ2(
			SETL("addr", jvm_local_addr(idx)),
			STOREW(VARL("addr"), ADD(LOADW(JVM_WORD_BITS, VARL("addr")), S32(delta))));
	}

	case BYTECODE_85_I2L:
		return SEQ3(
			SETL("a", LOADW(JVM_WORD_BITS, VARG("sp"))),
			SETG("sp", SUB(VARG("sp"), U32(JVM_SLOT_BYTES))),
			STOREW(VARG("sp"), SIGNED(JVM_LONG_BITS, VARL("a"))));
	case BYTECODE_88_L2I:
		return SEQ3(
			SETL("a", LOADW(JVM_LONG_BITS, VARG("sp"))),
			SETG("sp", ADD(VARG("sp"), U32(JVM_SLOT_BYTES))),
			STOREW(VARG("sp"), UNSIGNED(JVM_WORD_BITS, VARL("a"))));
	case BYTECODE_91_I2B:
		return jvm_unop32(SIGNED(JVM_WORD_BITS, UNSIGNED(JVM_BYTE_BITS, VARL("a"))));
	case BYTECODE_92_I2C:
		return jvm_unop32(UNSIGNED(JVM_WORD_BITS, UNSIGNED(JVM_SHORT_BITS, VARL("a"))));
	case BYTECODE_93_I2S:
		return jvm_unop32(SIGNED(JVM_WORD_BITS, UNSIGNED(JVM_SHORT_BITS, VARL("a"))));
	case BYTECODE_94_LCMP:
		return SEQ4(
			SETL("b", LOADW(JVM_LONG_BITS, VARG("sp"))),
			SETL("a", LOADW(JVM_LONG_BITS, ADD(VARG("sp"), U32(JVM_TWO_SLOT_BYTES)))),
			SETG("sp", ADD(VARG("sp"), U32(JVM_THREE_SLOT_BYTES))),
			STOREW(VARG("sp"),
				ITE(SGT(VARL("a"), VARL("b")), U32(1),
					ITE(SLT(VARL("a"), VARL("b")), S32(-1), U32(0)))));

	case BYTECODE_99_IFEQ:
	case BYTECODE_C6_IFNULL:
		return jvm_branch_unop(IS_ZERO(VARL("a")), jvm_branch_target(bc));
	case BYTECODE_9A_IFNE:
	case BYTECODE_C7_IFNONNULL:
		return jvm_branch_unop(NON_ZERO(VARL("a")), jvm_branch_target(bc));
	case BYTECODE_9B_IFLT:
		return jvm_branch_unop(SLT(VARL("a"), U32(0)), jvm_branch_target(bc));
	case BYTECODE_9C_IFGE:
		return jvm_branch_unop(SGE(VARL("a"), U32(0)), jvm_branch_target(bc));
	case BYTECODE_9D_IFGT:
		return jvm_branch_unop(SGT(VARL("a"), U32(0)), jvm_branch_target(bc));
	case BYTECODE_9E_IFLE:
		return jvm_branch_unop(SLE(VARL("a"), U32(0)), jvm_branch_target(bc));
	case BYTECODE_9F_IF_ICMPEQ:
	case BYTECODE_A5_IF_ACMPEQ:
		return jvm_branch_binop(EQ(VARL("a"), VARL("b")), jvm_branch_target(bc));
	case BYTECODE_A0_IF_ICMPNE:
	case BYTECODE_A6_IF_ACMPNE:
		return jvm_branch_binop(NE(VARL("a"), VARL("b")), jvm_branch_target(bc));
	case BYTECODE_A1_IF_ICMPLT:
		return jvm_branch_binop(SLT(VARL("a"), VARL("b")), jvm_branch_target(bc));
	case BYTECODE_A2_IF_ICMPGE:
		return jvm_branch_binop(SGE(VARL("a"), VARL("b")), jvm_branch_target(bc));
	case BYTECODE_A3_IF_ICMPGT:
		return jvm_branch_binop(SGT(VARL("a"), VARL("b")), jvm_branch_target(bc));
	case BYTECODE_A4_IF_ICMPLE:
		return jvm_branch_binop(SLE(VARL("a"), VARL("b")), jvm_branch_target(bc));
	case BYTECODE_A7_GOTO:
	case BYTECODE_C8_GOTO_W:
		return JMP(U32(jvm_branch_target(bc)));
	default:
		return NULL;
	}
}

/**
 * \brief Create the RzIL configuration for the Java bytecode analysis plugin
 *
 * \param analysis Active analysis instance
 * \return Newly allocated RzAnalysisILConfig, or NULL on allocation failure
 */
RZ_IPI RZ_NULLABLE RZ_OWN RzAnalysisILConfig *rz_java_il_config(RZ_NONNULL RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, NULL);
	RzAnalysisILConfig *cfg = rz_analysis_il_config_new(JVM_WORD_BITS, true, JVM_WORD_BITS);
	if (!cfg) {
		return NULL;
	}
	cfg->reg_bindings = java_reg_bindings;
	return cfg;
}

#include <rz_il/rz_il_opbuilder_end.h>
