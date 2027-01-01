// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file xap2_il.c
 * RzIL lifter of XAP2.
 *
 * The semantics come from CSR's GCC port (gcc/config/xap/xap.md and xap.c) and
 * from the code it generates:
 * - AH:AL is a 32-bit accumulator, AH being the high word. Shifts and rotates
 *   act on all of it, `smult`/`umult` write the product to it, `sdiv`/`udiv`
 *   divide it, leaving the quotient in AL and the remainder in AH.
 * - `asl` leaves the last bit shifted out in C and `rol`/`ror` rotate the 33
 *   bits C:AH:AL (the compiler extracts unsigned bit fields with `asl` + `ror`).
 * - C is the borrow of a subtraction: `bcs` is the unsigned <, `bcc` the
 *   unsigned >=, `bcz` the unsigned <=.
 * - `ld` sets Z and N (the startup code branches on them).
 * - `bsr` stores the return address in XH:X, `bra 0, X` (`rts`) returns to it,
 *   and the branches through memory take the high byte of the target from XH.
 * - `brxl` jumps to the next instruction plus X (the switch tables hold
 *   `label - next instruction`).
 * - `bc` copies AL words from `@X` to `@Y` and `bc2` from `@X` to `@AH`, leaving AL zero.
 * - `enter`/`leave` are the small model frames (X saved at `@(-2, Y)`), and
 *   `enterl`/`leavel` the large ones (XH also saved at `@(-1, Y)`).
 * - `trap #n` calls firmware function n of the BlueLab VM, which is not
 *   modelled: it sets the local `_trap` to n and does `goto trap`, whose hook
 *   does nothing, so the next instruction follows. The firmware functions
 *   take and return their values like the other functions.
 *
 * Not verified, because no public document describes them: the FLAGS bit layout
 * used by `ld`/`st FLAGS` (Z, N, C, V in bits 0 to 3), the flags after shifts
 * (Z and N of the 32-bit result), V (set like other CPUs do; only N != V, the
 * signed less-than, is known from the compiler), and that `st`, multiply and
 * divide leave the flags unchanged.
 */

#include "xap2_il.h"

#include <rz_il/rz_il_opbuilder_begin.h>

#define XAP2_IL_CODE_MASK   0xffffff ///< code word addresses have 24 bits
#define XAP2_IL_DATA_MASK   0xffff ///< data word addresses have 16 bits
#define XAP2_IL_WINDOW_BASE 0xffe0 ///< data address of the first register of the XAP2+ register window
#define XAP2_IL_XH_SHIFT    16 ///< XH is the high byte of the 24-bit XH:X
#define XAP2_IL_FLAG_Z      0x0001 ///< FLAGS bit of Z (not verified)
#define XAP2_IL_FLAG_N      0x0002 ///< FLAGS bit of N (not verified)
#define XAP2_IL_FLAG_C      0x0004 ///< FLAGS bit of C (not verified)
#define XAP2_IL_FLAG_V      0x0008 ///< FLAGS bit of V (not verified)
#define XAP2_IL_ROTATE_BITS 33 ///< `rol`/`ror` rotate C:AH:AL
#define XAP2_IL_CPU_SMALL   "small" ///< asm.cpu of the small memory model
#define XAP2_IL_TRAP_LABEL  "trap" ///< label of the BlueLab VM firmware calls
#define XAP2_IL_TRAP_VAR    "_trap" ///< local variable with the number of the firmware call

#define XAP2_IL_U24(x)  UN(24, (x))
#define XAP2_IL_ADDR(x) UN(XAP2_IL_ADDR_BITS, (x))

/// Registers at H'ffe0 and following, in the large model
static const Xap2Register xap2_window_large[] = { XAP2_REG_AH, XAP2_REG_AL, XAP2_REG_XH, XAP2_REG_X, XAP2_REG_Y };
/// Registers at H'ffe0 and following, in the small model
static const Xap2Register xap2_window_small[] = { XAP2_REG_AH, XAP2_REG_AL, XAP2_REG_X, XAP2_REG_Y };

/// Global variables of the VM, bound to the registers of the same name
static const char *xap2_il_reg_bindings[] = {
	"AH", "AL", "X", "Y", "XH", "UX", "UY", "Z", "N", "C", "V", NULL
};

/**
 * \brief Returns the memory model selected by asm.cpu.
 *
 * \param cpu value of asm.cpu, NULL or empty for the default
 * \return XAP2_MODEL_SMALL for "small", XAP2_MODEL_LARGE otherwise
 */
RZ_IPI Xap2MemoryModel xap2_memory_model_from_cpu(RZ_NULLABLE const char *cpu) {
	if (cpu && !rz_str_casecmp(cpu, XAP2_IL_CPU_SMALL)) {
		return XAP2_MODEL_SMALL;
	}
	return XAP2_MODEL_LARGE;
}

/**
 * \brief Returns the register that XAP2+ code accesses through a data address.
 *
 * \param address data address of a `@address` operand
 * \param model memory model, which decides the layout of the register window
 * \return the register, or XAP2_REG_NONE when \p address is ordinary memory
 */
RZ_IPI Xap2Register xap2_window_register(st32 address, Xap2MemoryModel model) {
	ut32 word = (ut32)address & XAP2_IL_DATA_MASK;
	if (word < XAP2_IL_WINDOW_BASE) {
		return XAP2_REG_NONE;
	}
	size_t index = word - XAP2_IL_WINDOW_BASE;
	if (model == XAP2_MODEL_SMALL) {
		return index < RZ_ARRAY_SIZE(xap2_window_small) ? xap2_window_small[index] : XAP2_REG_NONE;
	}
	return index < RZ_ARRAY_SIZE(xap2_window_large) ? xap2_window_large[index] : XAP2_REG_NONE;
}

/**
 * \brief Returns the IL byte address of a 16-bit data word address.
 */
static RzILOpPure *xap2_il_data_addr(RZ_NONNULL RZ_OWN RzILOpPure *word) {
	RzILOpPure *offset = SHIFTL0(UNSIGNED(XAP2_IL_ADDR_BITS, word), XAP2_IL_ADDR(1));
	return ADD(XAP2_IL_ADDR(XAP2_IL_DATA_BASE), offset);
}

/**
 * \brief Returns the IL byte address of a 24-bit code word address.
 */
static RzILOpPure *xap2_il_code_addr(RZ_NONNULL RZ_OWN RzILOpPure *word) {
	RzILOpPure *masked = LOGAND(UNSIGNED(XAP2_IL_ADDR_BITS, word), XAP2_IL_ADDR(XAP2_IL_CODE_MASK));
	return SHIFTL0(masked, XAP2_IL_ADDR(1));
}

/**
 * \brief Returns the 16-bit value of a register.
 *
 * XH is zero extended and FLAGS is packed from the Z, N, C and V flags.
 */
static RzILOpPure *xap2_il_read_reg(Xap2Register reg) {
	switch (reg) {
	case XAP2_REG_XH:
		return UNSIGNED(16, VARG("XH"));
	case XAP2_REG_FLAGS: {
		RzILOpPure *z = ITE(VARG("Z"), U16(XAP2_IL_FLAG_Z), U16(0));
		RzILOpPure *n = ITE(VARG("N"), U16(XAP2_IL_FLAG_N), U16(0));
		RzILOpPure *c = ITE(VARG("C"), U16(XAP2_IL_FLAG_C), U16(0));
		RzILOpPure *v = ITE(VARG("V"), U16(XAP2_IL_FLAG_V), U16(0));
		return LOGOR(LOGOR(z, n), LOGOR(c, v));
	}
	default:
		return VARG(xap2_register_name(reg));
	}
}

/**
 * \brief Writes the 16-bit \p value to a register.
 *
 * XH keeps the low byte and FLAGS sets the Z, N, C and V flags.
 */
static RzILOpEffect *xap2_il_write_reg(Xap2Register reg, RZ_NONNULL RZ_OWN RzILOpPure *value) {
	switch (reg) {
	case XAP2_REG_XH:
		return SETG("XH", UNSIGNED(8, value));
	case XAP2_REG_FLAGS:
		return SEQ5(SETL("_flags", value),
			SETG("Z", NON_ZERO(LOGAND(VARL("_flags"), U16(XAP2_IL_FLAG_Z)))),
			SETG("N", NON_ZERO(LOGAND(VARL("_flags"), U16(XAP2_IL_FLAG_N)))),
			SETG("C", NON_ZERO(LOGAND(VARL("_flags"), U16(XAP2_IL_FLAG_C)))),
			SETG("V", NON_ZERO(LOGAND(VARL("_flags"), U16(XAP2_IL_FLAG_V)))));
	default:
		return SETG(xap2_register_name(reg), value);
	}
}

/**
 * \brief Returns the IL byte address of the memory operand of \p insn.
 */
static RzILOpPure *xap2_il_operand_addr(RZ_NONNULL const Xap2Insn *insn) {
	if (insn->mode == XAP2_OPERAND_INDEXED) {
		RzILOpPure *word = ADD(xap2_il_read_reg(insn->index), U16((ut32)insn->value & XAP2_IL_DATA_MASK));
		return xap2_il_data_addr(word);
	}
	return xap2_il_data_addr(U16((ut32)insn->value & XAP2_IL_DATA_MASK));
}

/**
 * \brief Returns the 16-bit value of the immediate or memory operand of \p insn.
 *
 * `@address` operands in the register window read the register.
 */
static RzILOpPure *xap2_il_read_operand(RZ_NONNULL const Xap2Insn *insn, Xap2MemoryModel model) {
	switch (insn->mode) {
	case XAP2_OPERAND_IMMEDIATE:
		return U16((ut32)insn->value & XAP2_IL_DATA_MASK);
	case XAP2_OPERAND_DIRECT: {
		Xap2Register reg = xap2_window_register(insn->value, model);
		if (reg != XAP2_REG_NONE) {
			return xap2_il_read_reg(reg);
		}
		return LOADW(16, xap2_il_operand_addr(insn));
	}
	default:
		return LOADW(16, xap2_il_operand_addr(insn));
	}
}

/**
 * \brief Writes \p value to the memory operand of \p insn.
 *
 * `@address` operands in the register window write the register.
 */
static RzILOpEffect *xap2_il_write_operand(RZ_NONNULL const Xap2Insn *insn, Xap2MemoryModel model, RZ_NONNULL RZ_OWN RzILOpPure *value) {
	if (insn->mode == XAP2_OPERAND_DIRECT) {
		Xap2Register reg = xap2_window_register(insn->value, model);
		if (reg != XAP2_REG_NONE) {
			return xap2_il_write_reg(reg, value);
		}
	}
	return STOREW(xap2_il_operand_addr(insn), value);
}

/**
 * \brief Sets Z and N from the local variable \p name, and clears V.
 */
static RzILOpEffect *xap2_il_set_logic_flags(RZ_NONNULL const char *name) {
	return SEQ3(SETG("Z", IS_ZERO(VARL(name))), SETG("N", MSB(VARL(name))), SETG("V", IL_FALSE));
}

/**
 * \brief Lifts add, addc, sub, subc, nadd and cmp.
 *
 * The result is computed on 17 bits: bit 16 is the carry of an addition and
 * the borrow of a subtraction. `nadd r, op` computes `op - r`.
 *
 * \param insn decoded instruction
 * \param model memory model
 * \param is_sub true for a subtraction
 * \param use_carry true when C is added (addc) or subtracted (subc)
 * \param is_reversed true for nadd, which subtracts the register from the operand
 * \param write false for cmp, which only sets the flags
 */
static RzILOpEffect *xap2_il_arith(RZ_NONNULL const Xap2Insn *insn, Xap2MemoryModel model, bool is_sub, bool use_carry, bool is_reversed, bool write) {
	RzILOpPure *reg = xap2_il_read_reg(insn->reg);
	RzILOpPure *operand = xap2_il_read_operand(insn, model);
	RzILOpEffect *a = SETL("_a", is_reversed ? operand : reg);
	RzILOpEffect *b = SETL("_b", is_reversed ? reg : operand);
	RzILOpPure *carry = use_carry ? ITE(VARG("C"), UN(17, 1), UN(17, 0)) : UN(17, 0);
	RzILOpPure *wide = is_sub
		? SUB(SUB(UNSIGNED(17, VARL("_a")), UNSIGNED(17, VARL("_b"))), carry)
		: ADD(ADD(UNSIGNED(17, VARL("_a")), UNSIGNED(17, VARL("_b"))), carry);
	RzILOpPure *overflow = is_sub
		? LOGAND(LOGXOR(VARL("_a"), VARL("_b")), LOGXOR(VARL("_a"), VARL("_r")))
		: LOGAND(LOGXOR(VARL("_a"), VARL("_r")), LOGXOR(VARL("_b"), VARL("_r")));
	RzILOpEffect *flags = SEQ5(SETL("_r", UNSIGNED(16, VARL("_w"))),
		SETG("Z", IS_ZERO(VARL("_r"))),
		SETG("N", MSB(VARL("_r"))),
		SETG("C", MSB(VARL("_w"))),
		SETG("V", MSB(overflow)));
	RzILOpEffect *result = write ? xap2_il_write_reg(insn->reg, VARL("_r")) : EMPTY();
	return SEQ5(a, b, SETL("_w", wide), flags, result);
}

/**
 * \brief Lifts or, and and xor: Z and N from the result, V cleared, C kept.
 */
static RzILOpEffect *xap2_il_logic(RZ_NONNULL const Xap2Insn *insn, Xap2MemoryModel model) {
	RzILOpPure *reg = xap2_il_read_reg(insn->reg);
	RzILOpPure *operand = xap2_il_read_operand(insn, model);
	RzILOpPure *result = NULL;
	switch (insn->opcode) {
	case XAP2_OP_OR:
		result = LOGOR(reg, operand);
		break;
	case XAP2_OP_AND:
		result = LOGAND(reg, operand);
		break;
	default:
		result = LOGXOR(reg, operand);
		break;
	}
	return SEQ3(SETL("_r", result), xap2_il_set_logic_flags("_r"), xap2_il_write_reg(insn->reg, VARL("_r")));
}

/**
 * \brief Returns the 32-bit accumulator AH:AL.
 */
static RzILOpPure *xap2_il_accumulator(void) {
	return APPEND(VARG("AH"), VARG("AL"));
}

/**
 * \brief Writes the 32-bit local variable \p name to AH:AL.
 */
static RzILOpEffect *xap2_il_write_accumulator(RZ_NONNULL const char *name) {
	return SEQ2(SETG("AH", UNSIGNED(16, SHIFTR0(VARL(name), U32(16)))), SETG("AL", UNSIGNED(16, VARL(name))));
}

/**
 * \brief Lifts asl, asr and lsr, which shift AH:AL by the operand.
 *
 * C receives the last bit shifted out; a shift by 0 keeps it.
 */
static RzILOpEffect *xap2_il_shift(RZ_NONNULL const Xap2Insn *insn, Xap2MemoryModel model) {
	RzILOpPure *result = NULL;
	RzILOpPure *carry = NULL;
	switch (insn->opcode) {
	case XAP2_OP_ASL:
		// the bit shifted out of bit 31 lands in bit 32 of the 64-bit value
		result = SHIFTL0(VARL("_acc"), VARL("_n"));
		carry = LSB(SHIFTR0(SHIFTL0(UNSIGNED(64, VARL("_acc")), VARL("_n")), U32(32)));
		break;
	case XAP2_OP_ASR:
		result = SHIFTRA(VARL("_acc"), VARL("_n"));
		carry = LSB(SHIFTRA(VARL("_acc"), SUB(VARL("_n"), U16(1))));
		break;
	default:
		result = SHIFTR0(VARL("_acc"), VARL("_n"));
		carry = LSB(SHIFTR0(VARL("_acc"), SUB(VARL("_n"), U16(1))));
		break;
	}
	return SEQ7(SETL("_n", xap2_il_read_operand(insn, model)),
		SETL("_acc", xap2_il_accumulator()),
		SETG("C", ITE(IS_ZERO(VARL("_n")), VARG("C"), carry)),
		SETL("_res", result),
		SETG("Z", IS_ZERO(VARL("_res"))),
		SETG("N", MSB(VARL("_res"))),
		xap2_il_write_accumulator("_res"));
}

/**
 * \brief Lifts rol and ror, which rotate the 33 bits C:AH:AL by the operand.
 */
static RzILOpEffect *xap2_il_rotate(RZ_NONNULL const Xap2Insn *insn, Xap2MemoryModel model) {
	RzILOpPure *carry = ITE(VARG("C"), UN(XAP2_IL_ROTATE_BITS, 1ull << 32), UN(XAP2_IL_ROTATE_BITS, 0));
	RzILOpPure *value = LOGOR(carry, UNSIGNED(XAP2_IL_ROTATE_BITS, xap2_il_accumulator()));
	RzILOpPure *count = MOD(UNSIGNED(XAP2_IL_ROTATE_BITS, xap2_il_read_operand(insn, model)), UN(XAP2_IL_ROTATE_BITS, XAP2_IL_ROTATE_BITS));
	RzILOpPure *rest = SUB(UN(XAP2_IL_ROTATE_BITS, XAP2_IL_ROTATE_BITS), VARL("_k"));
	RzILOpPure *result = insn->opcode == XAP2_OP_ROL
		? LOGOR(SHIFTL0(VARL("_v"), VARL("_k")), SHIFTR0(VARL("_v"), rest))
		: LOGOR(SHIFTR0(VARL("_v"), VARL("_k")), SHIFTL0(VARL("_v"), rest));
	return SEQ8(SETL("_v", value),
		SETL("_k", count),
		SETL("_rot", result),
		SETG("C", MSB(VARL("_rot"))),
		SETL("_res", UNSIGNED(32, VARL("_rot"))),
		SETG("Z", IS_ZERO(VARL("_res"))),
		SETG("N", MSB(VARL("_res"))),
		xap2_il_write_accumulator("_res"));
}

/**
 * \brief Lifts smult and umult: AH:AL = AL * operand.
 */
static RzILOpEffect *xap2_il_mult(RZ_NONNULL const Xap2Insn *insn, Xap2MemoryModel model) {
	bool is_signed = insn->opcode == XAP2_OP_SMULT;
	RzILOpPure *a = is_signed ? SIGNED(32, VARG("AL")) : UNSIGNED(32, VARG("AL"));
	RzILOpPure *operand = xap2_il_read_operand(insn, model);
	RzILOpPure *b = is_signed ? SIGNED(32, operand) : UNSIGNED(32, operand);
	return SEQ2(SETL("_res", MUL(a, b)), xap2_il_write_accumulator("_res"));
}

/**
 * \brief Lifts sdiv and udiv: AL = AH:AL / operand, AH = AH:AL % operand.
 */
static RzILOpEffect *xap2_il_div(RZ_NONNULL const Xap2Insn *insn, Xap2MemoryModel model) {
	bool is_signed = insn->opcode == XAP2_OP_SDIV;
	RzILOpPure *operand = xap2_il_read_operand(insn, model);
	RzILOpPure *divisor = is_signed ? SIGNED(32, operand) : UNSIGNED(32, operand);
	RzILOpPure *quotient = is_signed ? SDIV(VARL("_acc"), VARL("_d")) : DIV(VARL("_acc"), VARL("_d"));
	RzILOpPure *remainder = is_signed ? SMOD(VARL("_acc"), VARL("_d")) : MOD(VARL("_acc"), VARL("_d"));
	return SEQ4(SETL("_acc", xap2_il_accumulator()),
		SETL("_d", divisor),
		SETG("AH", UNSIGNED(16, remainder)),
		SETG("AL", UNSIGNED(16, quotient)));
}

/**
 * \brief Returns the 24-bit code word address XH:X.
 */
static RzILOpPure *xap2_il_xh_x(void) {
	return LOGOR(SHIFTL0(UNSIGNED(24, VARG("XH")), XAP2_IL_U24(XAP2_IL_XH_SHIFT)), UNSIGNED(24, VARG("X")));
}

/**
 * \brief Returns the IL byte address a branch jumps to.
 *
 * Branches through memory read the low 16 bits of the target and take the
 * high byte from XH; `offset, X` branches jump to XH:X + offset.
 */
static RzILOpPure *xap2_il_branch_target(RZ_NONNULL const Xap2Insn *insn, Xap2MemoryModel model) {
	switch (insn->mode) {
	case XAP2_OPERAND_RELATIVE:
		return XAP2_IL_ADDR(insn->target);
	case XAP2_OPERAND_X_RELATIVE:
		return xap2_il_code_addr(ADD(xap2_il_xh_x(), XAP2_IL_U24((ut32)insn->value & XAP2_IL_CODE_MASK)));
	default: {
		RzILOpPure *high = SHIFTL0(UNSIGNED(24, VARG("XH")), XAP2_IL_U24(XAP2_IL_XH_SHIFT));
		return xap2_il_code_addr(LOGOR(high, UNSIGNED(24, xap2_il_read_operand(insn, model))));
	}
	}
}

/**
 * \brief Returns the condition of a conditional branch, or NULL for bra and bsr.
 */
static RzILOpBool *xap2_il_branch_condition(Xap2Opcode opcode) {
	switch (opcode) {
	case XAP2_OP_BEQ: return VARG("Z");
	case XAP2_OP_BNE: return INV(VARG("Z"));
	case XAP2_OP_BMI: return VARG("N");
	case XAP2_OP_BPL: return INV(VARG("N"));
	case XAP2_OP_BCS: return VARG("C");
	case XAP2_OP_BCC: return INV(VARG("C"));
	case XAP2_OP_BCZ: return OR(VARG("C"), VARG("Z"));
	case XAP2_OP_BLT: return XOR(VARG("N"), VARG("V"));
	case XAP2_OP_BGE: return INV(XOR(VARG("N"), VARG("V")));
	case XAP2_OP_BLE: return OR(VARG("Z"), XOR(VARG("N"), VARG("V")));
	case XAP2_OP_BGT: return AND(INV(VARG("Z")), INV(XOR(VARG("N"), VARG("V"))));
	default: return NULL;
	}
}

/**
 * \brief Lifts the branches and bsr, which stores the return address in XH:X.
 */
static RzILOpEffect *xap2_il_branch(RZ_NONNULL const Xap2Insn *insn, ut64 addr, Xap2MemoryModel model) {
	RzILOpPure *target = xap2_il_branch_target(insn, model);
	if (insn->opcode == XAP2_OP_BSR) {
		ut32 next = (ut32)((addr + insn->size) / XAP2_WORD_SIZE) & XAP2_IL_CODE_MASK;
		return SEQ4(SETL("_target", target),
			SETG("XH", U8(next >> XAP2_IL_XH_SHIFT)),
			SETG("X", U16(next & XAP2_IL_DATA_MASK)),
			JMP(VARL("_target")));
	}
	RzILOpBool *condition = xap2_il_branch_condition(insn->opcode);
	if (!condition) {
		return JMP(target);
	}
	return BRANCH(condition, JMP(target), NOP());
}

/**
 * \brief Lifts bc and bc2, which copy AL words from `@X` to `@Y` (bc) or `@AH` (bc2).
 *
 * X and the destination move past the copied words and AL ends at zero.
 */
static RzILOpEffect *xap2_il_block_copy(RZ_NONNULL const char *destination) {
	RzILOpEffect *copy = STOREW(xap2_il_data_addr(VARG(destination)), LOADW(16, xap2_il_data_addr(VARG("X"))));
	RzILOpEffect *body = SEQ4(copy,
		SETG("X", ADD(VARG("X"), U16(1))),
		SETG(destination, ADD(VARG(destination), U16(1))),
		SETG("AL", SUB(VARG("AL"), U16(1))));
	return REPEAT(NON_ZERO(VARG("AL")), body);
}

/**
 * \brief Returns the IL byte address of the data word at Y + \p offset.
 */
static RzILOpPure *xap2_il_frame_addr(st32 offset) {
	return xap2_il_data_addr(ADD(VARG("Y"), U16((ut32)offset & XAP2_IL_DATA_MASK)));
}

/**
 * \brief Lifts enter and enterl: save X (and XH for enterl) below Y, then Y -= n.
 */
static RzILOpEffect *xap2_il_enter(RZ_NONNULL const Xap2Insn *insn) {
	RzILOpEffect *save_x = STOREW(xap2_il_frame_addr(-2), VARG("X"));
	RzILOpEffect *frame = SETG("Y", SUB(VARG("Y"), U16((ut32)insn->value & XAP2_IL_DATA_MASK)));
	if (insn->opcode == XAP2_OP_ENTERL) {
		return SEQ3(STOREW(xap2_il_frame_addr(-1), UNSIGNED(16, VARG("XH"))), save_x, frame);
	}
	return SEQ2(save_x, frame);
}

/**
 * \brief Lifts leave and leavel: Y += n, restore XH (leavel), return to `@(-2, Y)`.
 */
static RzILOpEffect *xap2_il_leave(RZ_NONNULL const Xap2Insn *insn) {
	RzILOpEffect *frame = SETG("Y", ADD(VARG("Y"), U16((ut32)insn->value & XAP2_IL_DATA_MASK)));
	RzILOpPure *high = SHIFTL0(UNSIGNED(24, VARG("XH")), XAP2_IL_U24(XAP2_IL_XH_SHIFT));
	RzILOpPure *low = UNSIGNED(24, LOADW(16, xap2_il_frame_addr(-2)));
	RzILOpEffect *ret = JMP(xap2_il_code_addr(LOGOR(high, low)));
	if (insn->opcode == XAP2_OP_LEAVEL) {
		RzILOpEffect *restore = SETG("XH", UNSIGNED(8, LOADW(16, xap2_il_frame_addr(-1))));
		return SEQ3(frame, restore, ret);
	}
	return SEQ2(frame, ret);
}

/**
 * \brief Lifts ld and st of FLAGS, UX, UY and XH (`@(offset, Y)` only) and of the
 * ALU registers. Only the ld of an ALU register sets the flags.
 */
static RzILOpEffect *xap2_il_load(RZ_NONNULL const Xap2Insn *insn, Xap2MemoryModel model) {
	RzILOpPure *operand = xap2_il_read_operand(insn, model);
	switch (insn->reg) {
	case XAP2_REG_AH:
	case XAP2_REG_AL:
	case XAP2_REG_X:
	case XAP2_REG_Y:
		return SEQ3(SETL("_r", operand), xap2_il_set_logic_flags("_r"), xap2_il_write_reg(insn->reg, VARL("_r")));
	default:
		return xap2_il_write_reg(insn->reg, operand);
	}
}

/**
 * \brief Lifts one decoded XAP2 instruction.
 *
 * \param insn decoded instruction
 * \param addr byte address of \p insn
 * \param model memory model, for the registers accessed through data addresses
 * \return the effect, or NULL for brk, rti and invalid words, whose effect is unknown
 */
RZ_IPI RZ_OWN RzILOpEffect *xap2_il_op(RZ_NONNULL const Xap2Insn *insn, ut64 addr, Xap2MemoryModel model) {
	rz_return_val_if_fail(insn, NULL);
	switch (insn->opcode) {
	case XAP2_OP_NOP:
	case XAP2_OP_PREFIX:
	case XAP2_OP_UNSIGNED:
	case XAP2_OP_SLEEP:
	case XAP2_OP_SIF:
	case XAP2_OP_PRINT:
		return NOP();
	case XAP2_OP_RTS:
		return JMP(xap2_il_code_addr(xap2_il_xh_x()));
	case XAP2_OP_TRAP:
		return SEQ2(SETL(XAP2_IL_TRAP_VAR, U8((ut32)insn->value & UT8_MAX)), GOTO(XAP2_IL_TRAP_LABEL));
	case XAP2_OP_BRXL: {
		ut32 next = (ut32)((addr + insn->size) / XAP2_WORD_SIZE) & XAP2_IL_CODE_MASK;
		return JMP(xap2_il_code_addr(ADD(XAP2_IL_U24(next), SIGNED(24, VARG("X")))));
	}
	case XAP2_OP_BC:
		return xap2_il_block_copy("Y");
	case XAP2_OP_BC2:
		return xap2_il_block_copy("AH");
	case XAP2_OP_ENTER:
	case XAP2_OP_ENTERL:
		return xap2_il_enter(insn);
	case XAP2_OP_LEAVE:
	case XAP2_OP_LEAVEL:
		return xap2_il_leave(insn);
	case XAP2_OP_LD:
		return xap2_il_load(insn, model);
	case XAP2_OP_ST:
		return xap2_il_write_operand(insn, model, xap2_il_read_reg(insn->reg));
	case XAP2_OP_ADD:
		return xap2_il_arith(insn, model, false, false, false, true);
	case XAP2_OP_ADDC:
		return xap2_il_arith(insn, model, false, true, false, true);
	case XAP2_OP_SUB:
		return xap2_il_arith(insn, model, true, false, false, true);
	case XAP2_OP_SUBC:
		return xap2_il_arith(insn, model, true, true, false, true);
	case XAP2_OP_NADD:
		return xap2_il_arith(insn, model, true, false, true, true);
	case XAP2_OP_CMP:
		return xap2_il_arith(insn, model, true, false, false, false);
	case XAP2_OP_OR:
	case XAP2_OP_AND:
	case XAP2_OP_XOR:
		return xap2_il_logic(insn, model);
	case XAP2_OP_TST:
		return SEQ2(SETL("_r", xap2_il_read_operand(insn, model)), xap2_il_set_logic_flags("_r"));
	case XAP2_OP_SMULT:
	case XAP2_OP_UMULT:
		return xap2_il_mult(insn, model);
	case XAP2_OP_SDIV:
	case XAP2_OP_UDIV:
		return xap2_il_div(insn, model);
	case XAP2_OP_ASL:
	case XAP2_OP_ASR:
	case XAP2_OP_LSR:
		return xap2_il_shift(insn, model);
	case XAP2_OP_ROL:
	case XAP2_OP_ROR:
		return xap2_il_rotate(insn, model);
	case XAP2_OP_BRA:
	case XAP2_OP_BLT:
	case XAP2_OP_BPL:
	case XAP2_OP_BMI:
	case XAP2_OP_BNE:
	case XAP2_OP_BEQ:
	case XAP2_OP_BCC:
	case XAP2_OP_BCS:
	case XAP2_OP_BGT:
	case XAP2_OP_BGE:
	case XAP2_OP_BLE:
	case XAP2_OP_BCZ:
	case XAP2_OP_BSR:
		return xap2_il_branch(insn, addr, model);
	default:
		// brk and rti: their effect on the processor state is not documented
		return NULL;
	}
}

/**
 * \brief Hook of the `trap` label: the firmware of the BlueLab VM is not modelled.
 */
static void xap2_il_label_trap(RzILVM *vm, RzILOpEffect *op) {
	// the firmware call returns to the next instruction, changing nothing known
}

/**
 * \brief Returns the RzIL configuration of XAP2.
 *
 * PC and the IL addresses have 32 bits; memory 0 holds the code at `word * 2`
 * and the data words at `XAP2_IL_DATA_BASE + word * 2`, little endian.
 * The `trap` label is the call of a firmware function (`trap #n`).
 */
RZ_IPI RZ_OWN RzAnalysisILConfig *xap2_il_config(RZ_NONNULL RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, NULL);
	RzAnalysisILConfig *cfg = rz_analysis_il_config_new(XAP2_IL_ADDR_BITS, false, XAP2_IL_ADDR_BITS);
	if (!cfg) {
		return NULL;
	}
	cfg->reg_bindings = xap2_il_reg_bindings;
	RzILEffectLabel *trap = rz_il_effect_label_new(XAP2_IL_TRAP_LABEL, EFFECT_LABEL_SYSCALL);
	if (!trap) {
		rz_analysis_il_config_free(cfg);
		return NULL;
	}
	trap->hook = xap2_il_label_trap;
	rz_analysis_il_config_add_label(cfg, trap);
	return cfg;
}

#include <rz_il/rz_il_opbuilder_end.h>
