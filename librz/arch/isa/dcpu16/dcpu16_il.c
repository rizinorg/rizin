// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include "dcpu16_il.h"
#include <rz_il/rz_il_opbuilder_begin.h>

/** \brief Keep arithmetic in the 16-bit word space until a memory access or jump. */
static RZ_OWN RzILOpPure *byte_address(RZ_OWN RZ_NONNULL RzILOpPure *word) {
	return APPEND(word, UN(1, 0));
}

static RZ_OWN RzILOpPure *address(RZ_NONNULL const Dcpu16Operand *arg) {
	switch (arg->type) {
	case DCPU16_MEMORY:
		return UN(DCPU16_ADDR_BITS, dcpu16_byte_addr(arg->value));
	case DCPU16_INDEXED:
		return byte_address(ADD(VARG(arg->reg), U16(arg->value)));
	default:
		return byte_address(VARG(arg->reg));
	}
}

static RZ_OWN RzILOpPure *read_value(RZ_NONNULL const Dcpu16Operand *arg, ut16 pc) {
	if (arg->type == DCPU16_PC) {
		return U16(pc);
	}
	if (arg->type == DCPU16_LITERAL) {
		return U16(arg->value);
	}
	if (dcpu16_is_memory(arg->type)) {
		return LOADW(16, address(arg));
	}
	return VARG(arg->reg);
}

/** \brief PUSH decrements before the access. POP increments after it, even for a destination. */
static RZ_OWN RzILOpEffect *stack_access(Dcpu16OperandType type, RZ_OWN RZ_NONNULL RzILOpEffect *access) {
	switch (type) {
	case DCPU16_PUSH:
		return SEQ2(SETG("sp", SUB(VARG("sp"), U16(1))), access);
	case DCPU16_POP:
		return SEQ2(access, SETG("sp", ADD(VARG("sp"), U16(1))));
	default:
		return access;
	}
}

/**
 * \brief The first operand is evaluated before the source. Save a memory
 * destination's address across a second stack access and any write to O.
 */
static RZ_OWN RzILOpEffect *first_operand(RZ_NONNULL const Dcpu16Instruction *insn, ut16 pc) {
	const Dcpu16Operand *a = &insn->a;
	if (dcpu16_is_conditional(insn->opcode) || !dcpu16_is_memory(a->type)) {
		return stack_access(a->type, SETL("lhs", read_value(a, pc)));
	}
	RzILOpEffect *save = SETL("dst", address(a));
	if (insn->opcode != DCPU16_SET) {
		save = SEQ2(save, SETL("lhs", LOADW(16, VARL("dst"))));
	}
	return stack_access(a->type, save);
}

static RZ_OWN RzILOpEffect *write_value(RZ_NONNULL const Dcpu16Operand *arg,
	RZ_OWN RZ_NONNULL RzILOpPure *value) {
	if (arg->type == DCPU16_PC) {
		return JMP(byte_address(value));
	}
	if (arg->type == DCPU16_LITERAL) {
		// An ignored write still permits stack and overflow side effects.
		rz_il_op_pure_free(value);
		return NOP();
	}
	if (dcpu16_is_memory(arg->type)) {
		return STOREW(VARL("dst"), value);
	}
	return SETG(arg->reg, value);
}

/**
 * \brief A single 32-bit result supplies both the destination and O. DIV and
 * SHR have the quotient or shifted word in the upper half and the fraction
 * in the lower half. SUB underflow naturally fills the upper half with ones.
 */
static RZ_OWN RzILOpEffect *wide_result(RZ_NONNULL const Dcpu16Instruction *insn) {
	RzILOpPure *result;
	switch (insn->opcode) {
	case DCPU16_ADD:
		result = ADD(UNSIGNED(32, VARL("lhs")), UNSIGNED(32, VARL("rhs")));
		break;
	case DCPU16_SUB:
		result = SUB(UNSIGNED(32, VARL("lhs")), UNSIGNED(32, VARL("rhs")));
		break;
	case DCPU16_MUL:
		result = MUL(UNSIGNED(32, VARL("lhs")), UNSIGNED(32, VARL("rhs")));
		break;
	case DCPU16_DIV:
		result = ITE(IS_ZERO(VARL("rhs")), U32(0),
			DIV(APPEND(VARL("lhs"), U16(0)), UNSIGNED(32, VARL("rhs"))));
		break;
	case DCPU16_SHL:
		result = SHIFTL0(UNSIGNED(32, VARL("lhs")), VARL("rhs"));
		break;
	case DCPU16_SHR:
		result = SHIFTR0(APPEND(VARL("lhs"), U16(0)), VARL("rhs"));
		break;
	default:
		rz_warn_if_reached();
		return NULL;
	}
	bool fraction = insn->opcode == DCPU16_DIV || insn->opcode == DCPU16_SHR;
	RzILOpPure *lo = UNSIGNED(16, VARL("result"));
	RzILOpPure *hi = UNSIGNED(16, SHIFTR0(VARL("result"), U8(16)));
	return SEQ3(SETL("result", result), SETG("o", fraction ? lo : hi),
		write_value(&insn->a, fraction ? hi : lo));
}

/** \brief Runtime equivalent of dcpu16_needs_word() for an isolated IF. */
static RZ_OWN RzILOpBool *has_extension(ut8 shift) {
	RzILOpPure *field = SHIFTR0(VARL("header"), U8(shift));
	return OR(EQ(LOGAND(DUP(field), U16(0x38)), U16(DCPU16_INDEXED)),
		EQ(LOGAND(field, U16(0x3e)), U16(DCPU16_MEMORY)));
}

/**
 * \brief An isolated instruction may have no lookahead or IO binding. In that
 * case let the VM size the skipped instruction from its first word at runtime.
 */
static RZ_OWN RzILOpEffect *skip_next(RZ_NONNULL const RzAnalysisOp *op) {
	if (op->jump != UT64_MAX) {
		return JMP(UN(DCPU16_ADDR_BITS, op->jump));
	}
	RzILOpBool *basic = NON_ZERO(LOGAND(VARL("header"), U16(0xf)));
	RzILOpPure *a = BOOL_TO_BV(AND(basic, has_extension(4)), 16);
	RzILOpPure *b = BOOL_TO_BV(has_extension(10), 16);
	ut16 after_header = op->fail / DCPU16_WORD_BYTES + 1;
	return SEQ2(SETL("header", LOADW(16, UN(DCPU16_ADDR_BITS, op->fail))),
		JMP(byte_address(ADD(U16(after_header), ADD(a, b)))));
}

static RZ_OWN RzILOpEffect *operation(RZ_NONNULL const Dcpu16Instruction *insn,
	RZ_NONNULL const RzAnalysisOp *op, ut16 next) {
	RzILOpBool *skip;
	switch (insn->opcode) {
	case DCPU16_JSR:
		return SEQ3(SETG("sp", SUB(VARG("sp"), U16(1))),
			STOREW(byte_address(VARG("sp")), U16(next)),
			JMP(byte_address(VARL("rhs"))));
	case DCPU16_SET:
		return write_value(&insn->a, VARL("rhs"));
	case DCPU16_MOD:
		return write_value(&insn->a, ITE(IS_ZERO(VARL("rhs")), U16(0), MOD(VARL("lhs"), VARL("rhs"))));
	case DCPU16_AND:
		return write_value(&insn->a, LOGAND(VARL("lhs"), VARL("rhs")));
	case DCPU16_BOR:
		return write_value(&insn->a, LOGOR(VARL("lhs"), VARL("rhs")));
	case DCPU16_XOR:
		return write_value(&insn->a, LOGXOR(VARL("lhs"), VARL("rhs")));
	case DCPU16_IFE:
		skip = NE(VARL("lhs"), VARL("rhs"));
		break;
	case DCPU16_IFN:
		skip = EQ(VARL("lhs"), VARL("rhs"));
		break;
	case DCPU16_IFG:
		skip = ULE(VARL("lhs"), VARL("rhs"));
		break;
	case DCPU16_IFB:
		skip = IS_ZERO(LOGAND(VARL("lhs"), VARL("rhs")));
		break;
	default:
		return wide_result(insn);
	}
	return BRANCH(skip, skip_next(op), NOP());
}

/** \brief Lift one decoded v1.1 instruction. PC advances as each word is fetched. */
RZ_IPI RZ_OWN RzILOpEffect *dcpu16_lift(RZ_NONNULL const Dcpu16Instruction *insn,
	RZ_NONNULL const RzAnalysisOp *op) {
	ut16 next = (op->addr + op->size) / DCPU16_WORD_BYTES;
	RzILOpPure *src = read_value(&insn->b, next);
	bool set = insn->opcode == DCPU16_SET;
	bool need_a = insn->opcode != DCPU16_JSR && (!set || dcpu16_is_memory(insn->a.type));
	RzILOpEffect *effect;
	if (set && insn->b.type != DCPU16_POP && insn->b.type != DCPU16_PUSH) {
		effect = write_value(&insn->a, src);
	} else {
		RzILOpEffect *read = stack_access(insn->b.type, SETL("rhs", src));
		effect = SEQ2(read, operation(insn, op, next));
	}
	if (need_a) {
		ut16 pc = op->addr / DCPU16_WORD_BYTES + 1;
		effect = SEQ2(first_operand(insn, pc), effect);
	}
	return effect;
}

#include <rz_il/rz_il_opbuilder_end.h>
