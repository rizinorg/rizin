// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2025 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>

/**
 * \file mips_assembler.c
 * MIPS assembler (MIPS I to MIPS64 integer instructions) and the GNU as macros
 * (pseudo-instructions) built on top of them.
 *
 * The operands follow the GNU as order (destination first). The macros are
 * expanded in `.set noreorder` mode: no nop is placed in the branch delay slots
 * and $at is used as temporary register when needed.
 */

#define MIPS_REG_ZERO 0
#define MIPS_REG_AT   1
#define MIPS_REG_RA   31

#define MIPS_MAX_INSTRUCTIONS 8

// major opcodes
#define MIPS_OP_SPECIAL 0x00000000u
#define MIPS_OP_REGIMM  0x04000000u
#define MIPS_OP_BEQ     0x10000000u
#define MIPS_OP_BNE     0x14000000u
#define MIPS_OP_ADDIU   0x24000000u
#define MIPS_OP_SLTI    0x28000000u
#define MIPS_OP_SLTIU   0x2c000000u
#define MIPS_OP_ORI     0x34000000u
#define MIPS_OP_XORI    0x38000000u
#define MIPS_OP_LUI     0x3c000000u
#define MIPS_OP_DADDIU  0x64000000u
#define MIPS_OP_LB      0x80000000u
#define MIPS_OP_LWL     0x88000000u
#define MIPS_OP_LBU     0x90000000u
#define MIPS_OP_LWR     0x98000000u
#define MIPS_OP_SB      0xa0000000u
#define MIPS_OP_SWL     0xa8000000u
#define MIPS_OP_SWR     0xb8000000u

// SPECIAL functions
#define MIPS_FN_SLL    0x00u
#define MIPS_FN_SRL    0x02u
#define MIPS_FN_SLLV   0x04u
#define MIPS_FN_SRLV   0x06u
#define MIPS_FN_JR     0x08u
#define MIPS_FN_JALR   0x09u
#define MIPS_FN_MFHI   0x10u
#define MIPS_FN_MFLO   0x12u
#define MIPS_FN_DIV    0x1au
#define MIPS_FN_DIVU   0x1bu
#define MIPS_FN_DDIV   0x1eu
#define MIPS_FN_DDIVU  0x1fu
#define MIPS_FN_ADDU   0x21u
#define MIPS_FN_SUB    0x22u
#define MIPS_FN_SUBU   0x23u
#define MIPS_FN_OR     0x25u
#define MIPS_FN_XOR    0x26u
#define MIPS_FN_NOR    0x27u
#define MIPS_FN_SLT    0x2au
#define MIPS_FN_SLTU   0x2bu
#define MIPS_FN_DADDU  0x2du
#define MIPS_FN_DSUB   0x2eu
#define MIPS_FN_DSUBU  0x2fu
#define MIPS_FN_DSLL   0x38u
#define MIPS_FN_DSLL32 0x3cu

// REGIMM rt codes
#define MIPS_RI_BGEZ   0x00010000u
#define MIPS_RI_BGEZAL 0x00110000u

#define MIPS_R(fn, rs, rt, rd, sa) (MIPS_OP_SPECIAL | ((rs) << 21) | ((rt) << 16) | ((rd) << 11) | ((sa) << 6) | (fn))
#define MIPS_I(op, rs, rt, imm)    ((op) | ((rs) << 21) | ((rt) << 16) | ((ut32)(imm) & 0xffffu))

/**
 * \brief Instruction being assembled.
 */
typedef struct mips_asm_t {
	ut64 pc; ///< address of the first instruction
	bool be; ///< big endian
	bool is_64; ///< 64 bits ISA
	const char *mnemonic; ///< the mnemonic
	const char *ops[6]; ///< the operands (a memory operand `off(base)` is split in two operands)
	size_t n_ops; ///< number of operands
	ut32 code[MIPS_MAX_INSTRUCTIONS]; ///< encoded instructions
	size_t n_code; ///< number of encoded instructions
} MipsAsm;

typedef bool (*MipsEncoder)(MipsAsm *as, ut32 opcode);

/**
 * \brief A real instruction: the encoder writes one instruction from the opcode and the operands.
 */
typedef struct mips_op_t {
	const char *mnemonic;
	MipsEncoder encoder;
	ut32 opcode;
	bool only_64; ///< available only on 64 bits ISAs
} MipsOp;

typedef bool (*MipsMacro)(MipsAsm *as);

/**
 * \brief A macro (pseudo-instruction): it can write more than one instruction.
 */
typedef struct mips_macro_t {
	const char *mnemonic;
	MipsMacro expand;
} MipsMacroOp;

typedef struct mips_reg_t {
	const char *name;
	ut32 number;
} MipsReg;

// clang-format off
static const MipsReg mips_registers[] = {
	{ "zero", 0 }, { "at", 1 }, { "v0", 2 }, { "v1", 3 },
	{ "a0", 4 }, { "a1", 5 }, { "a2", 6 }, { "a3", 7 },
	{ "t0", 8 }, { "t1", 9 }, { "t2", 10 }, { "t3", 11 },
	{ "t4", 12 }, { "t5", 13 }, { "t6", 14 }, { "t7", 15 },
	{ "s0", 16 }, { "s1", 17 }, { "s2", 18 }, { "s3", 19 },
	{ "s4", 20 }, { "s5", 21 }, { "s6", 22 }, { "s7", 23 },
	{ "t8", 24 }, { "t9", 25 }, { "k0", 26 }, { "k1", 27 },
	{ "gp", 28 }, { "sp", 29 }, { "fp", 30 }, { "s8", 30 }, { "ra", 31 },
};
// clang-format on

/**
 * \brief Parses an integer literal with an optional leading sign.
 *
 * \param str   The literal
 * \param value Set to the parsed value
 * \return true when \p str is an integer literal within [-UT64_MAX, UT64_MAX] (wrapped to 64 bits).
 */
static bool mips_parse_integer(RZ_NULLABLE const char *str, RZ_NONNULL RZ_OUT st64 *value) {
	if (RZ_STR_ISEMPTY(str)) {
		return false;
	}
	const bool negative = *str == '-';
	if (*str == '-' || *str == '+') {
		str++;
	}
	ut64 number = 0;
	if (!rz_num_is_int_literal(str, &number, NULL)) {
		return false;
	}
	*value = negative ? (st64)(0 - number) : (st64)number;
	return true;
}

/**
 * \brief Parses an integer operand within [min, max].
 *
 * \param str   The operand
 * \param min   The minimum value
 * \param max   The maximum value
 * \param value Set to the parsed value
 * \return true when \p str is an integer within the range.
 */
static bool mips_parse_range(RZ_NULLABLE const char *str, st64 min, st64 max, RZ_NONNULL RZ_OUT st64 *value) {
	st64 number = 0;
	if (!mips_parse_integer(str, &number) || number < min || number > max) {
		return false;
	}
	*value = number;
	return true;
}

/**
 * \brief Parses a general purpose register: `$name`, `name`, `$rN` or `$N` (a bare N is an integer).
 *
 * \param str The operand
 * \param reg Set to the register number
 * \return true when \p str is a register.
 */
static bool mips_parse_gpr(RZ_NULLABLE const char *str, RZ_NONNULL RZ_OUT ut32 *reg) {
	if (RZ_STR_ISEMPTY(str)) {
		return false;
	}
	const bool dollar = *str == '$';
	str += dollar;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(mips_registers); ++i) {
		if (!strcmp(str, mips_registers[i].name)) {
			*reg = mips_registers[i].number;
			return true;
		}
	}
	if (*str == 'r') {
		str++;
	} else if (!dollar) {
		return false;
	}
	ut64 number = 0;
	if (!IS_DIGIT(*str) || !rz_num_is_int_literal(str, &number, NULL) || number > 31) {
		return false;
	}
	// only decimal numbers are register names
	if (str[0] == '0' && str[1]) {
		return false;
	}
	*reg = (ut32)number;
	return true;
}

/**
 * \brief Parses a floating point condition code: `$fccN`, `fccN` or `N`, with N in [0, 7].
 */
static bool mips_parse_fcc(RZ_NULLABLE const char *str, RZ_NONNULL RZ_OUT ut32 *fcc) {
	if (RZ_STR_ISEMPTY(str)) {
		return false;
	}
	str += *str == '$';
	if (rz_str_startswith(str, "fcc")) {
		str += 3;
	}
	st64 number = 0;
	if (!mips_parse_range(str, 0, 7, &number)) {
		return false;
	}
	*fcc = (ut32)number;
	return true;
}

static bool mips_gpr(MipsAsm *as, size_t idx, ut32 *reg) {
	return idx < as->n_ops && mips_parse_gpr(as->ops[idx], reg);
}

static bool mips_imm(MipsAsm *as, size_t idx, st64 min, st64 max, st64 *value) {
	return idx < as->n_ops && mips_parse_range(as->ops[idx], min, max, value);
}

static bool mips_integer(MipsAsm *as, size_t idx, st64 *value) {
	return idx < as->n_ops && mips_parse_integer(as->ops[idx], value);
}

/**
 * \brief Appends an encoded instruction.
 */
static bool mips_emit(RZ_NONNULL MipsAsm *as, ut32 code) {
	if (as->n_code >= MIPS_MAX_INSTRUCTIONS) {
		return false;
	}
	as->code[as->n_code++] = code;
	return true;
}

/**
 * \brief Address of the next instruction that will be emitted.
 */
static ut64 mips_pc(RZ_NONNULL const MipsAsm *as) {
	return as->pc + as->n_code * 4;
}

/**
 * \brief Emits a pc relative branch (from the address of the delay slot) to target.
 *
 * \param as     The instruction being assembled
 * \param opcode The branch without the offset
 * \param target The destination of the branch
 * \return false when the target is not aligned or not reachable.
 */
static bool mips_emit_branch(RZ_NONNULL MipsAsm *as, ut32 opcode, ut64 target) {
	const st64 offset = (st64)(target - (mips_pc(as) + 4));
	if (offset & 3 || offset < ((st64)ST16_MIN * 4) || offset > ((st64)ST16_MAX * 4)) {
		return false;
	}
	return mips_emit(as, opcode | ((ut32)(offset >> 2) & 0xffffu));
}

/**
 * \brief Emits the instructions to load a 32 bits value (sign extended on 64 bits) into rt.
 *
 * - addiu rt, $zero, imm      when imm fits in a signed 16 bits immediate
 * - ori rt, $zero, imm        when imm is within [0, 0xffff]
 * - lui rt, hi (+ ori rt, rt, lo when lo is not zero)
 */
static bool mips_emit_li32(RZ_NONNULL MipsAsm *as, ut32 rt, st64 imm) {
	if (imm >= ST16_MIN && imm <= ST16_MAX) {
		return mips_emit(as, MIPS_I(MIPS_OP_ADDIU, MIPS_REG_ZERO, rt, imm));
	} else if (imm >= 0 && imm <= UT16_MAX) {
		return mips_emit(as, MIPS_I(MIPS_OP_ORI, MIPS_REG_ZERO, rt, imm));
	}
	const ut32 value = (ut32)imm;
	if (!mips_emit(as, MIPS_I(MIPS_OP_LUI, 0, rt, value >> 16))) {
		return false;
	}
	return !(value & 0xffff) || mips_emit(as, MIPS_I(MIPS_OP_ORI, rt, rt, value));
}

/**
 * \brief Emits dsll/dsll32 rt, rt, shift (shift within [1, 32]).
 */
static bool mips_emit_dsll(RZ_NONNULL MipsAsm *as, ut32 rt, ut32 shift) {
	if (shift >= 32) {
		return mips_emit(as, MIPS_R(MIPS_FN_DSLL32, 0, rt, rt, shift - 32));
	}
	return mips_emit(as, MIPS_R(MIPS_FN_DSLL, 0, rt, rt, shift));
}

/**
 * \brief Emits the instructions to load any 64 bits value into rt (64 bits ISA only).
 */
static bool mips_emit_li64(RZ_NONNULL MipsAsm *as, ut32 rt, ut64 value) {
	if ((st64)value >= ST32_MIN && (st64)value <= ST32_MAX) {
		return mips_emit_li32(as, rt, (st64)value);
	}
	ut32 shift = 0;
	if (!(value >> 32)) {
		// [0x80000000, 0xffffffff]: ori rt, $zero, hi; dsll rt, rt, 16; ori rt, rt, lo
		if (!mips_emit(as, MIPS_I(MIPS_OP_ORI, MIPS_REG_ZERO, rt, value >> 16))) {
			return false;
		}
		shift = 16;
	} else {
		if (!mips_emit_li32(as, rt, (st32)(value >> 32))) {
			return false;
		}
		shift = 16;
		const ut32 mid = (value >> 16) & 0xffff;
		if (mid) {
			if (!mips_emit_dsll(as, rt, shift) || !mips_emit(as, MIPS_I(MIPS_OP_ORI, rt, rt, mid))) {
				return false;
			}
			shift = 0;
		}
		shift += 16;
	}
	const ut32 low = value & 0xffff;
	if (!mips_emit_dsll(as, rt, shift)) {
		return false;
	}
	return !low || mips_emit(as, MIPS_I(MIPS_OP_ORI, rt, rt, low));
}

/**
 * \brief Emits the instructions to load an immediate into rt: 32 bits values only, unless 64 bits ISA.
 */
static bool mips_emit_li(RZ_NONNULL MipsAsm *as, ut32 rt, st64 imm, bool allow_64) {
	if (allow_64 && as->is_64) {
		return mips_emit_li64(as, rt, (ut64)imm);
	} else if (imm < ST32_MIN || imm > (st64)UT32_MAX) {
		return false;
	} else if (as->is_64 && imm > ST32_MAX) {
		// lui sign extends: [0x80000000, 0xffffffff] needs a 64 bits sequence
		return mips_emit_li64(as, rt, (ut64)imm);
	}
	return mips_emit_li32(as, rt, imm);
}

/* ------------------------------------------------------------------------- */
/* real instructions                                                         */
/* ------------------------------------------------------------------------- */

/* nop, syscall, eret */
static bool mips_enc_none(MipsAsm *as, ut32 opcode) {
	return as->n_ops == 0 && mips_emit(as, opcode);
}

/* add rd, rs, rt */
static bool mips_enc_rd_rs_rt(MipsAsm *as, ut32 opcode) {
	ut32 rd, rs, rt;
	if (as->n_ops != 3 || !mips_gpr(as, 0, &rd) || !mips_gpr(as, 1, &rs) || !mips_gpr(as, 2, &rt)) {
		return false;
	}
	return mips_emit(as, opcode | (rs << 21) | (rt << 16) | (rd << 11));
}

/* sllv rd, rt, rs */
static bool mips_enc_rd_rt_rs(MipsAsm *as, ut32 opcode) {
	ut32 rd, rs, rt;
	if (as->n_ops != 3 || !mips_gpr(as, 0, &rd) || !mips_gpr(as, 1, &rt) || !mips_gpr(as, 2, &rs)) {
		return false;
	}
	return mips_emit(as, opcode | (rs << 21) | (rt << 16) | (rd << 11));
}

/* sll rd, rt, sa */
static bool mips_enc_rd_rt_sa(MipsAsm *as, ut32 opcode) {
	ut32 rd, rt;
	st64 sa;
	if (as->n_ops != 3 || !mips_gpr(as, 0, &rd) || !mips_gpr(as, 1, &rt) || !mips_imm(as, 2, 0, 31, &sa)) {
		return false;
	}
	return mips_emit(as, opcode | (rt << 16) | (rd << 11) | ((ut32)sa << 6));
}

/* mult rs, rt */
static bool mips_enc_rs_rt(MipsAsm *as, ut32 opcode) {
	ut32 rs, rt;
	if (as->n_ops != 2 || !mips_gpr(as, 0, &rs) || !mips_gpr(as, 1, &rt)) {
		return false;
	}
	return mips_emit(as, opcode | (rs << 21) | (rt << 16));
}

/* div rs, rt | div $zero, rs, rt */
static bool mips_enc_div(MipsAsm *as, ut32 opcode) {
	ut32 rs, rt, rd;
	if (as->n_ops == 2) {
		return mips_enc_rs_rt(as, opcode);
	} else if (as->n_ops != 3 || !mips_gpr(as, 0, &rd) || rd != MIPS_REG_ZERO ||
		!mips_gpr(as, 1, &rs) || !mips_gpr(as, 2, &rt)) {
		return false;
	}
	return mips_emit(as, opcode | (rs << 21) | (rt << 16));
}

/* addiu rt, rs, simm16 */
static bool mips_enc_rt_rs_simm(MipsAsm *as, ut32 opcode) {
	ut32 rt, rs;
	st64 imm;
	if (as->n_ops != 3 || !mips_gpr(as, 0, &rt) || !mips_gpr(as, 1, &rs) || !mips_imm(as, 2, ST16_MIN, ST16_MAX, &imm)) {
		return false;
	}
	return mips_emit(as, MIPS_I(opcode, rs, rt, imm));
}

/* andi rt, rs, uimm16 */
static bool mips_enc_rt_rs_uimm(MipsAsm *as, ut32 opcode) {
	ut32 rt, rs;
	st64 imm;
	if (as->n_ops != 3 || !mips_gpr(as, 0, &rt) || !mips_gpr(as, 1, &rs) || !mips_imm(as, 2, 0, UT16_MAX, &imm)) {
		return false;
	}
	return mips_emit(as, MIPS_I(opcode, rs, rt, imm));
}

/* lui rt, uimm16 */
static bool mips_enc_rt_uimm(MipsAsm *as, ut32 opcode) {
	ut32 rt;
	st64 imm;
	if (as->n_ops != 2 || !mips_gpr(as, 0, &rt) || !mips_imm(as, 1, 0, UT16_MAX, &imm)) {
		return false;
	}
	return mips_emit(as, MIPS_I(opcode, 0, rt, imm));
}

/* mfhi rd */
static bool mips_enc_rd(MipsAsm *as, ut32 opcode) {
	ut32 rd;
	if (as->n_ops != 1 || !mips_gpr(as, 0, &rd)) {
		return false;
	}
	return mips_emit(as, opcode | (rd << 11));
}

/* mthi rs, jr rs */
static bool mips_enc_rs(MipsAsm *as, ut32 opcode) {
	ut32 rs;
	if (as->n_ops != 1 || !mips_gpr(as, 0, &rs)) {
		return false;
	}
	return mips_emit(as, opcode | (rs << 21));
}

/* lw rt, offset(base) */
static bool mips_enc_mem(MipsAsm *as, ut32 opcode) {
	ut32 rt, base;
	st64 offset;
	if (as->n_ops != 3 || !mips_gpr(as, 0, &rt) || !mips_imm(as, 1, ST16_MIN, ST16_MAX, &offset) || !mips_gpr(as, 2, &base)) {
		return false;
	}
	return mips_emit(as, MIPS_I(opcode, base, rt, offset));
}

/* beq rs, rt, target */
static bool mips_enc_rs_rt_branch(MipsAsm *as, ut32 opcode) {
	ut32 rs, rt;
	st64 target;
	if (as->n_ops != 3 || !mips_gpr(as, 0, &rs) || !mips_gpr(as, 1, &rt) || !mips_integer(as, 2, &target)) {
		return false;
	}
	return mips_emit_branch(as, opcode | (rs << 21) | (rt << 16), target);
}

/* bgez rs, target */
static bool mips_enc_rs_branch(MipsAsm *as, ut32 opcode) {
	ut32 rs;
	st64 target;
	if (as->n_ops != 2 || !mips_gpr(as, 0, &rs) || !mips_integer(as, 1, &target)) {
		return false;
	}
	return mips_emit_branch(as, opcode | (rs << 21), target);
}

/* teqi rs, simm16 */
static bool mips_enc_rs_simm(MipsAsm *as, ut32 opcode) {
	ut32 rs;
	st64 imm;
	if (as->n_ops != 2 || !mips_gpr(as, 0, &rs) || !mips_imm(as, 1, ST16_MIN, ST16_MAX, &imm)) {
		return false;
	}
	return mips_emit(as, MIPS_I(opcode, rs, 0, imm));
}

/* jalr rs | jalr rd, rs */
static bool mips_enc_jalr(MipsAsm *as, ut32 opcode) {
	ut32 rd = MIPS_REG_RA, rs;
	if (as->n_ops == 1) {
		if (!mips_gpr(as, 0, &rs)) {
			return false;
		}
	} else if (as->n_ops != 2 || !mips_gpr(as, 0, &rd) || !mips_gpr(as, 1, &rs)) {
		return false;
	}
	return mips_emit(as, opcode | (rs << 21) | (rd << 11));
}

/* movf rd, rs | movf rd, rs, cc */
static bool mips_enc_movf(MipsAsm *as, ut32 opcode) {
	ut32 rd, rs, cc = 0;
	if ((as->n_ops != 2 && as->n_ops != 3) || !mips_gpr(as, 0, &rd) || !mips_gpr(as, 1, &rs)) {
		return false;
	} else if (as->n_ops == 3 && !mips_parse_fcc(as->ops[2], &cc)) {
		return false;
	}
	return mips_emit(as, opcode | (rs << 21) | (cc << 18) | (rd << 11));
}

/* break | break code | break code, code2 */
static bool mips_enc_break(MipsAsm *as, ut32 opcode) {
	st64 code = 0, code2 = 0;
	if (as->n_ops > 2 ||
		(as->n_ops > 0 && !mips_imm(as, 0, 0, 0x3ff, &code)) ||
		(as->n_ops > 1 && !mips_imm(as, 1, 0, 0x3ff, &code2))) {
		return false;
	}
	return mips_emit(as, opcode | ((ut32)code << 16) | ((ut32)code2 << 6));
}

/* j target */
static bool mips_enc_jump(MipsAsm *as, ut32 opcode) {
	st64 target;
	if (as->n_ops != 1 || !mips_integer(as, 0, &target)) {
		return false;
	}
	// the target is within the 256MB region of the delay slot
	const ut64 region = (mips_pc(as) + 4) & ~(ut64)0x0fffffff;
	if (target & 3 || ((ut64)target & ~(ut64)0x0fffffff) != region) {
		return false;
	}
	return mips_emit(as, opcode | (((ut64)target >> 2) & 0x3ffffffu));
}

// clang-format off
static const MipsOp mips_opcodes[] = {
	{ "nop",     mips_enc_none,         0x00000000, false }, /// nop
	{ "ssnop",   mips_enc_none,         0x00000040, false }, /// ssnop
	{ "ehb",     mips_enc_none,         0x000000c0, false }, /// ehb
	{ "sync",    mips_enc_none,         0x0000000f, false }, /// sync
	{ "eret",    mips_enc_none,         0x42000018, false }, /// eret
	{ "syscall", mips_enc_none,         0x0000000c, false }, /// syscall
	{ "add",     mips_enc_rd_rs_rt,     0x00000020, false }, /// add $t1, $t2, $t3
	{ "addu",    mips_enc_rd_rs_rt,     0x00000021, false }, /// addu $t1, $t2, $t3
	{ "sub",     mips_enc_rd_rs_rt,     0x00000022, false }, /// sub $t1, $t2, $t3
	{ "subu",    mips_enc_rd_rs_rt,     0x00000023, false }, /// subu $t1, $t2, $t3
	{ "and",     mips_enc_rd_rs_rt,     0x00000024, false }, /// and $t1, $t2, $t3
	{ "or",      mips_enc_rd_rs_rt,     0x00000025, false }, /// or $t1, $t2, $t3
	{ "xor",     mips_enc_rd_rs_rt,     0x00000026, false }, /// xor $t1, $t2, $t3
	{ "nor",     mips_enc_rd_rs_rt,     0x00000027, false }, /// nor $t1, $t2, $t3
	{ "slt",     mips_enc_rd_rs_rt,     0x0000002a, false }, /// slt $t1, $t2, $t3
	{ "sltu",    mips_enc_rd_rs_rt,     0x0000002b, false }, /// sltu $t1, $t2, $t3
	{ "movz",    mips_enc_rd_rs_rt,     0x0000000a, false }, /// movz $t1, $t2, $t3
	{ "movn",    mips_enc_rd_rs_rt,     0x0000000b, false }, /// movn $t1, $t2, $t3
	{ "mul",     mips_enc_rd_rs_rt,     0x70000002, false }, /// mul $t1, $t2, $t3
	{ "dadd",    mips_enc_rd_rs_rt,     0x0000002c, true  }, /// dadd $t1, $t2, $t3
	{ "daddu",   mips_enc_rd_rs_rt,     0x0000002d, true  }, /// daddu $t1, $t2, $t3
	{ "dsub",    mips_enc_rd_rs_rt,     0x0000002e, true  }, /// dsub $t1, $t2, $t3
	{ "dsubu",   mips_enc_rd_rs_rt,     0x0000002f, true  }, /// dsubu $t1, $t2, $t3
	{ "sllv",    mips_enc_rd_rt_rs,     0x00000004, false }, /// sllv $t1, $t2, $t3
	{ "srlv",    mips_enc_rd_rt_rs,     0x00000006, false }, /// srlv $t1, $t2, $t3
	{ "srav",    mips_enc_rd_rt_rs,     0x00000007, false }, /// srav $t1, $t2, $t3
	{ "dsllv",   mips_enc_rd_rt_rs,     0x00000014, true  }, /// dsllv $t1, $t2, $t3
	{ "dsrlv",   mips_enc_rd_rt_rs,     0x00000016, true  }, /// dsrlv $t1, $t2, $t3
	{ "dsrav",   mips_enc_rd_rt_rs,     0x00000017, true  }, /// dsrav $t1, $t2, $t3
	{ "sll",     mips_enc_rd_rt_sa,     0x00000000, false }, /// sll $t1, $t2, 10
	{ "srl",     mips_enc_rd_rt_sa,     0x00000002, false }, /// srl $t1, $t2, 10
	{ "sra",     mips_enc_rd_rt_sa,     0x00000003, false }, /// sra $t1, $t2, 10
	{ "dsll",    mips_enc_rd_rt_sa,     0x00000038, true  }, /// dsll $t1, $t2, 10
	{ "dsrl",    mips_enc_rd_rt_sa,     0x0000003a, true  }, /// dsrl $t1, $t2, 10
	{ "dsra",    mips_enc_rd_rt_sa,     0x0000003b, true  }, /// dsra $t1, $t2, 10
	{ "dsll32",  mips_enc_rd_rt_sa,     0x0000003c, true  }, /// dsll32 $t1, $t2, 10
	{ "dsrl32",  mips_enc_rd_rt_sa,     0x0000003e, true  }, /// dsrl32 $t1, $t2, 10
	{ "dsra32",  mips_enc_rd_rt_sa,     0x0000003f, true  }, /// dsra32 $t1, $t2, 10
	{ "mult",    mips_enc_rs_rt,        0x00000018, false }, /// mult $t1, $t2
	{ "multu",   mips_enc_rs_rt,        0x00000019, false }, /// multu $t1, $t2
	{ "dmult",   mips_enc_rs_rt,        0x0000001c, true  }, /// dmult $t1, $t2
	{ "dmultu",  mips_enc_rs_rt,        0x0000001d, true  }, /// dmultu $t1, $t2
	{ "madd",    mips_enc_rs_rt,        0x70000000, false }, /// madd $t1, $t2
	{ "maddu",   mips_enc_rs_rt,        0x70000001, false }, /// maddu $t1, $t2
	{ "msub",    mips_enc_rs_rt,        0x70000004, false }, /// msub $t1, $t2
	{ "msubu",   mips_enc_rs_rt,        0x70000005, false }, /// msubu $t1, $t2
	{ "teq",     mips_enc_rs_rt,        0x00000034, false }, /// teq $t1, $t2
	{ "tne",     mips_enc_rs_rt,        0x00000036, false }, /// tne $t1, $t2
	{ "tge",     mips_enc_rs_rt,        0x00000030, false }, /// tge $t1, $t2
	{ "tgeu",    mips_enc_rs_rt,        0x00000031, false }, /// tgeu $t1, $t2
	{ "tlt",     mips_enc_rs_rt,        0x00000032, false }, /// tlt $t1, $t2
	{ "tltu",    mips_enc_rs_rt,        0x00000033, false }, /// tltu $t1, $t2
	{ "div",     mips_enc_div,          0x0000001a, false }, /// div $t1, $t2
	{ "divu",    mips_enc_div,          0x0000001b, false }, /// divu $t1, $t2
	{ "ddiv",    mips_enc_div,          0x0000001e, true  }, /// ddiv $t1, $t2
	{ "ddivu",   mips_enc_div,          0x0000001f, true  }, /// ddivu $t1, $t2
	{ "addi",    mips_enc_rt_rs_simm,   0x20000000, false }, /// addi $t1, $t2, -100
	{ "addiu",   mips_enc_rt_rs_simm,   0x24000000, false }, /// addiu $t1, $t2, -100
	{ "slti",    mips_enc_rt_rs_simm,   0x28000000, false }, /// slti $t1, $t2, -100
	{ "sltiu",   mips_enc_rt_rs_simm,   0x2c000000, false }, /// sltiu $t1, $t2, -100
	{ "daddi",   mips_enc_rt_rs_simm,   0x60000000, true  }, /// daddi $t1, $t2, -100
	{ "daddiu",  mips_enc_rt_rs_simm,   0x64000000, true  }, /// daddiu $t1, $t2, -100
	{ "andi",    mips_enc_rt_rs_uimm,   0x30000000, false }, /// andi $t1, $t2, 100
	{ "ori",     mips_enc_rt_rs_uimm,   0x34000000, false }, /// ori $t1, $t2, 100
	{ "xori",    mips_enc_rt_rs_uimm,   0x38000000, false }, /// xori $t1, $t2, 100
	{ "lui",     mips_enc_rt_uimm,      0x3c000000, false }, /// lui $t1, 100
	{ "mfhi",    mips_enc_rd,           0x00000010, false }, /// mfhi $t1
	{ "mflo",    mips_enc_rd,           0x00000012, false }, /// mflo $t1
	{ "mthi",    mips_enc_rs,           0x00000011, false }, /// mthi $t1
	{ "mtlo",    mips_enc_rs,           0x00000013, false }, /// mtlo $t1
	{ "jr",      mips_enc_rs,           0x00000008, false }, /// jr $t1
	{ "jalr",    mips_enc_jalr,         0x00000009, false }, /// jalr $t1, $t2
	{ "lb",      mips_enc_mem,          0x80000000, false }, /// lb $t1, -100($t2)
	{ "lh",      mips_enc_mem,          0x84000000, false }, /// lh $t1, -100($t2)
	{ "lwl",     mips_enc_mem,          0x88000000, false }, /// lwl $t1, -100($t2)
	{ "lw",      mips_enc_mem,          0x8c000000, false }, /// lw $t1, -100($t2)
	{ "lbu",     mips_enc_mem,          0x90000000, false }, /// lbu $t1, -100($t2)
	{ "lhu",     mips_enc_mem,          0x94000000, false }, /// lhu $t1, -100($t2)
	{ "lwr",     mips_enc_mem,          0x98000000, false }, /// lwr $t1, -100($t2)
	{ "lwu",     mips_enc_mem,          0x9c000000, true  }, /// lwu $t1, -100($t2)
	{ "sb",      mips_enc_mem,          0xa0000000, false }, /// sb $t1, -100($t2)
	{ "sh",      mips_enc_mem,          0xa4000000, false }, /// sh $t1, -100($t2)
	{ "swl",     mips_enc_mem,          0xa8000000, false }, /// swl $t1, -100($t2)
	{ "sw",      mips_enc_mem,          0xac000000, false }, /// sw $t1, -100($t2)
	{ "swr",     mips_enc_mem,          0xb8000000, false }, /// swr $t1, -100($t2)
	{ "ll",      mips_enc_mem,          0xc0000000, false }, /// ll $t1, -100($t2)
	{ "sc",      mips_enc_mem,          0xe0000000, false }, /// sc $t1, -100($t2)
	{ "ldl",     mips_enc_mem,          0x68000000, true  }, /// ldl $t1, -100($t2)
	{ "ldr",     mips_enc_mem,          0x6c000000, true  }, /// ldr $t1, -100($t2)
	{ "ld",      mips_enc_mem,          0xdc000000, true  }, /// ld $t1, -100($t2)
	{ "sdl",     mips_enc_mem,          0xb0000000, true  }, /// sdl $t1, -100($t2)
	{ "sdr",     mips_enc_mem,          0xb4000000, true  }, /// sdr $t1, -100($t2)
	{ "sd",      mips_enc_mem,          0xfc000000, true  }, /// sd $t1, -100($t2)
	{ "beq",     mips_enc_rs_rt_branch, 0x10000000, false }, /// beq $t1, $t2, label
	{ "bne",     mips_enc_rs_rt_branch, 0x14000000, false }, /// bne $t1, $t2, label
	{ "blez",    mips_enc_rs_branch,    0x18000000, false }, /// blez $t1, label
	{ "bgtz",    mips_enc_rs_branch,    0x1c000000, false }, /// bgtz $t1, label
	{ "bltz",    mips_enc_rs_branch,    0x04000000, false }, /// bltz $t1, label
	{ "bgez",    mips_enc_rs_branch,    0x04010000, false }, /// bgez $t1, label
	{ "bltzal",  mips_enc_rs_branch,    0x04100000, false }, /// bltzal $t1, label
	{ "bgezal",  mips_enc_rs_branch,    0x04110000, false }, /// bgezal $t1, label
	{ "teqi",    mips_enc_rs_simm,      0x040c0000, false }, /// teqi $t1, -100
	{ "tnei",    mips_enc_rs_simm,      0x040e0000, false }, /// tnei $t1, -100
	{ "tgei",    mips_enc_rs_simm,      0x04080000, false }, /// tgei $t1, -100
	{ "tgeiu",   mips_enc_rs_simm,      0x04090000, false }, /// tgeiu $t1, -100
	{ "tlti",    mips_enc_rs_simm,      0x040a0000, false }, /// tlti $t1, -100
	{ "tltiu",   mips_enc_rs_simm,      0x040b0000, false }, /// tltiu $t1, -100
	{ "movf",    mips_enc_movf,         0x00000001, false }, /// movf $t1, $t2, 1
	{ "movt",    mips_enc_movf,         0x00010001, false }, /// movt $t1, $t2, 1
	{ "break",   mips_enc_break,        0x0000000d, false }, /// break 0, 100
	{ "j",       mips_enc_jump,         0x08000000, false }, /// j target
	{ "jal",     mips_enc_jump,         0x0c000000, false }, /// jal target
};
// clang-format on

/* ------------------------------------------------------------------------- */
/* macros (pseudo-instructions)                                              */
/* ------------------------------------------------------------------------- */

/**
 * \brief Gets the value of the second source operand: rt, or $at loaded with an immediate.
 *
 * \param as  The instruction being assembled
 * \param idx The index of the operand
 * \param reg Set to the register holding the value
 * \return false when the operand is neither a register nor an immediate.
 */
static bool mips_macro_source(RZ_NONNULL MipsAsm *as, size_t idx, RZ_NONNULL RZ_OUT ut32 *reg) {
	if (mips_gpr(as, idx, reg)) {
		return true;
	}
	st64 imm;
	if (!mips_integer(as, idx, &imm) || !mips_emit_li(as, MIPS_REG_AT, imm, true)) {
		return false;
	}
	*reg = MIPS_REG_AT;
	return true;
}

/* move rd, rs */
static bool mips_macro_move(MipsAsm *as) {
	ut32 rd, rs;
	if (as->n_ops != 2 || !mips_gpr(as, 0, &rd) || !mips_gpr(as, 1, &rs)) {
		return false;
	}
	return mips_emit(as, MIPS_R(as->is_64 ? MIPS_FN_DADDU : MIPS_FN_ADDU, rs, MIPS_REG_ZERO, rd, 0));
}

/* li rt, imm (32 bits) */
static bool mips_macro_li(MipsAsm *as) {
	ut32 rt;
	st64 imm;
	if (as->n_ops != 2 || !mips_gpr(as, 0, &rt) || !mips_integer(as, 1, &imm)) {
		return false;
	}
	return mips_emit_li(as, rt, imm, false);
}

/* dli rt, imm (64 bits; like GNU as, it is li on 32 bits ISAs) */
static bool mips_macro_dli(MipsAsm *as) {
	ut32 rt;
	st64 imm;
	if (as->n_ops != 2 || !mips_gpr(as, 0, &rt) || !mips_integer(as, 1, &imm)) {
		return false;
	} else if (!as->is_64) {
		return mips_emit_li(as, rt, imm, false);
	}
	return mips_emit_li64(as, rt, (ut64)imm);
}

/**
 * \brief la/dla rt, address | la/dla rt, offset(base)
 */
static bool mips_macro_load_address(MipsAsm *as, bool is_64) {
	ut32 rt, base;
	st64 address;
	if (!mips_gpr(as, 0, &rt) || !mips_integer(as, 1, &address)) {
		return false;
	} else if (as->n_ops == 2) {
		return is_64 ? mips_emit_li64(as, rt, (ut64)address) : mips_emit_li(as, rt, address, false);
	} else if (as->n_ops != 3 || !mips_gpr(as, 2, &base)) {
		return false;
	}
	const ut32 add = is_64 ? MIPS_FN_DADDU : MIPS_FN_ADDU;
	if (address >= ST16_MIN && address <= ST16_MAX) {
		return mips_emit(as, MIPS_I(is_64 ? MIPS_OP_DADDIU : MIPS_OP_ADDIU, base, rt, address));
	}
	ut32 tmp = rt == base ? MIPS_REG_AT : rt;
	bool ok = is_64 ? mips_emit_li64(as, tmp, (ut64)address) : mips_emit_li(as, tmp, address, false);
	return ok && mips_emit(as, MIPS_R(add, tmp, base, rt, 0));
}

static bool mips_macro_la(MipsAsm *as) {
	return mips_macro_load_address(as, false);
}

/* like GNU as, dla is la on 32 bits ISAs */
static bool mips_macro_dla(MipsAsm *as) {
	return mips_macro_load_address(as, as->is_64);
}

/* b target */
static bool mips_macro_b(MipsAsm *as) {
	st64 target;
	if (as->n_ops != 1 || !mips_integer(as, 0, &target)) {
		return false;
	}
	return mips_emit_branch(as, MIPS_OP_BEQ, target);
}

/* bal target */
static bool mips_macro_bal(MipsAsm *as) {
	st64 target;
	if (as->n_ops != 1 || !mips_integer(as, 0, &target)) {
		return false;
	}
	return mips_emit_branch(as, MIPS_OP_REGIMM | MIPS_RI_BGEZAL, target);
}

/**
 * \brief beqz/bnez rs, target
 */
static bool mips_macro_branch_zero(MipsAsm *as, ut32 opcode) {
	ut32 rs;
	st64 target;
	if (as->n_ops != 2 || !mips_gpr(as, 0, &rs) || !mips_integer(as, 1, &target)) {
		return false;
	}
	return mips_emit_branch(as, opcode | (rs << 21), target);
}

static bool mips_macro_beqz(MipsAsm *as) {
	return mips_macro_branch_zero(as, MIPS_OP_BEQ);
}

static bool mips_macro_bnez(MipsAsm *as) {
	return mips_macro_branch_zero(as, MIPS_OP_BNE);
}

/**
 * \brief beq/bne rs, imm, target
 */
static bool mips_macro_branch_imm(MipsAsm *as, ut32 opcode) {
	ut32 rs, rt;
	st64 target;
	if (as->n_ops != 3 || !mips_gpr(as, 0, &rs) || !mips_integer(as, 2, &target) || !mips_macro_source(as, 1, &rt)) {
		return false;
	}
	return mips_emit_branch(as, opcode | (rs << 21) | (rt << 16), target);
}

static bool mips_macro_beq(MipsAsm *as) {
	return mips_macro_branch_imm(as, MIPS_OP_BEQ);
}

static bool mips_macro_bne(MipsAsm *as) {
	return mips_macro_branch_imm(as, MIPS_OP_BNE);
}

/**
 * \brief Compare and branch: blt, bge, bgt, ble (and their unsigned variants) rs, rt|imm, target
 *
 * - blt rs, rt  -> slt $at, rs, rt; bne $at, $zero, target
 * - bge rs, rt  -> slt $at, rs, rt; beq $at, $zero, target
 * - bgt rs, rt  -> slt $at, rt, rs; bne $at, $zero, target
 * - ble rs, rt  -> slt $at, rt, rs; beq $at, $zero, target
 *
 * With an immediate, blt/bge use slti(u) when it fits, and bgt/ble become
 * bge/blt with imm + 1.
 *
 * \param as       The instruction being assembled
 * \param swap     True for bgt and ble (compare rt < rs)
 * \param taken_lt True when the branch is taken on "less than" (blt, bgt)
 * \param is_unsigned True for the unsigned variants
 */
static bool mips_macro_compare_branch(MipsAsm *as, bool swap, bool taken_lt, bool is_unsigned) {
	ut32 rs, rt;
	st64 target, imm;
	if (as->n_ops != 3 || !mips_gpr(as, 0, &rs) || !mips_integer(as, 2, &target)) {
		return false;
	}
	const ut32 branch = taken_lt ? MIPS_OP_BNE : MIPS_OP_BEQ;
	if (!mips_gpr(as, 1, &rt)) {
		if (!mips_integer(as, 1, &imm)) {
			return false;
		}
		if (swap) {
			// rs > imm  <=>  !(rs < imm + 1), rs <= imm  <=>  rs < imm + 1
			if (imm == (is_unsigned ? (st64)UT32_MAX : (st64)ST32_MAX) && !as->is_64) {
				return false;
			}
			imm++;
		}
		const ut32 cmp = swap ? (taken_lt ? MIPS_OP_BEQ : MIPS_OP_BNE) : branch;
		if (imm >= ST16_MIN && imm <= ST16_MAX) {
			return mips_emit(as, MIPS_I(is_unsigned ? MIPS_OP_SLTIU : MIPS_OP_SLTI, rs, MIPS_REG_AT, imm)) &&
				mips_emit_branch(as, cmp | (MIPS_REG_AT << 21), target);
		}
		return mips_emit_li(as, MIPS_REG_AT, imm, true) &&
			mips_emit(as, MIPS_R(is_unsigned ? MIPS_FN_SLTU : MIPS_FN_SLT, rs, MIPS_REG_AT, MIPS_REG_AT, 0)) &&
			mips_emit_branch(as, cmp | (MIPS_REG_AT << 21), target);
	}
	const ut32 lhs = swap ? rt : rs;
	const ut32 rhs = swap ? rs : rt;
	return mips_emit(as, MIPS_R(is_unsigned ? MIPS_FN_SLTU : MIPS_FN_SLT, lhs, rhs, MIPS_REG_AT, 0)) &&
		mips_emit_branch(as, branch | (MIPS_REG_AT << 21), target);
}

static bool mips_macro_blt(MipsAsm *as) {
	return mips_macro_compare_branch(as, false, true, false);
}

static bool mips_macro_bltu(MipsAsm *as) {
	return mips_macro_compare_branch(as, false, true, true);
}

static bool mips_macro_bge(MipsAsm *as) {
	return mips_macro_compare_branch(as, false, false, false);
}

static bool mips_macro_bgeu(MipsAsm *as) {
	return mips_macro_compare_branch(as, false, false, true);
}

static bool mips_macro_bgt(MipsAsm *as) {
	return mips_macro_compare_branch(as, true, true, false);
}

static bool mips_macro_bgtu(MipsAsm *as) {
	return mips_macro_compare_branch(as, true, true, true);
}

static bool mips_macro_ble(MipsAsm *as) {
	return mips_macro_compare_branch(as, true, false, false);
}

static bool mips_macro_bleu(MipsAsm *as) {
	return mips_macro_compare_branch(as, true, false, true);
}

/**
 * \brief Unary macros: op rd, rs | op rd (rd = rs)
 */
static bool mips_macro_unary(MipsAsm *as, ut32 *rd, ut32 *rs) {
	if (as->n_ops == 1) {
		return mips_gpr(as, 0, rd) && mips_gpr(as, 0, rs);
	}
	return as->n_ops == 2 && mips_gpr(as, 0, rd) && mips_gpr(as, 1, rs);
}

/* neg rd, rs -> sub rd, $zero, rs */
static bool mips_macro_neg(MipsAsm *as) {
	ut32 rd, rs;
	return mips_macro_unary(as, &rd, &rs) && mips_emit(as, MIPS_R(MIPS_FN_SUB, MIPS_REG_ZERO, rs, rd, 0));
}

/* negu rd, rs -> subu rd, $zero, rs */
static bool mips_macro_negu(MipsAsm *as) {
	ut32 rd, rs;
	return mips_macro_unary(as, &rd, &rs) && mips_emit(as, MIPS_R(MIPS_FN_SUBU, MIPS_REG_ZERO, rs, rd, 0));
}

/* dneg rd, rs -> dsub rd, $zero, rs */
static bool mips_macro_dneg(MipsAsm *as) {
	ut32 rd, rs;
	return as->is_64 && mips_macro_unary(as, &rd, &rs) && mips_emit(as, MIPS_R(MIPS_FN_DSUB, MIPS_REG_ZERO, rs, rd, 0));
}

/* dnegu rd, rs -> dsubu rd, $zero, rs */
static bool mips_macro_dnegu(MipsAsm *as) {
	ut32 rd, rs;
	return as->is_64 && mips_macro_unary(as, &rd, &rs) && mips_emit(as, MIPS_R(MIPS_FN_DSUBU, MIPS_REG_ZERO, rs, rd, 0));
}

/* not rd, rs -> nor rd, rs, $zero */
static bool mips_macro_not(MipsAsm *as) {
	ut32 rd, rs;
	return mips_macro_unary(as, &rd, &rs) && mips_emit(as, MIPS_R(MIPS_FN_NOR, rs, MIPS_REG_ZERO, rd, 0));
}

/**
 * \brief abs/dabs rd, rs -> bgez rs, 1f; move rd, rs (delay slot); neg rd, rs; 1:
 */
static bool mips_macro_absolute(MipsAsm *as, bool is_64) {
	ut32 rd, rs;
	if (!mips_macro_unary(as, &rd, &rs)) {
		return false;
	}
	const ut32 move = MIPS_R(as->is_64 ? MIPS_FN_DADDU : MIPS_FN_ADDU, rs, MIPS_REG_ZERO, rd, 0);
	const ut32 neg = MIPS_R(is_64 ? MIPS_FN_DSUB : MIPS_FN_SUB, MIPS_REG_ZERO, rs, rd, 0);
	return mips_emit(as, MIPS_OP_REGIMM | MIPS_RI_BGEZ | (rs << 21) | 2) &&
		mips_emit(as, move) &&
		mips_emit(as, neg);
}

static bool mips_macro_abs(MipsAsm *as) {
	return mips_macro_absolute(as, false);
}

static bool mips_macro_dabs(MipsAsm *as) {
	return as->is_64 && mips_macro_absolute(as, true);
}

/**
 * \brief Three operands ALU instruction with an immediate: op rd, rs, imm
 *
 * Uses the immediate form when the value fits (negated for the subtractions),
 * otherwise loads the value in $at.
 *
 * \param as     The instruction being assembled
 * \param fn     The SPECIAL function of the register form
 * \param iop    The immediate form opcode (0 when there is none)
 * \param is_signed  True when the immediate form takes a signed value
 * \param negate True for the subtractions
 */
static bool mips_macro_alu_imm(MipsAsm *as, ut32 fn, ut32 iop, bool is_signed, bool negate) {
	ut32 rd, rs;
	st64 imm;
	if (as->n_ops == 2) {
		// op rd, imm -> op rd, rd, imm
		if (!mips_gpr(as, 0, &rd) || !mips_integer(as, 1, &imm)) {
			return false;
		}
		rs = rd;
	} else if (as->n_ops != 3 || !mips_gpr(as, 0, &rd) || !mips_gpr(as, 1, &rs) || !mips_integer(as, 2, &imm)) {
		return false;
	}
	const st64 value = negate ? -imm : imm;
	if (iop && ((is_signed && value >= ST16_MIN && value <= ST16_MAX) || (!is_signed && value >= 0 && value <= UT16_MAX))) {
		return mips_emit(as, MIPS_I(iop, rs, rd, value));
	}
	return mips_emit_li(as, MIPS_REG_AT, imm, true) && mips_emit(as, MIPS_R(fn, rs, MIPS_REG_AT, rd, 0));
}

static bool mips_macro_add(MipsAsm *as) {
	return mips_macro_alu_imm(as, 0x20, 0x20000000, true, false);
}

static bool mips_macro_addu(MipsAsm *as) {
	return mips_macro_alu_imm(as, MIPS_FN_ADDU, MIPS_OP_ADDIU, true, false);
}

static bool mips_macro_sub(MipsAsm *as) {
	return mips_macro_alu_imm(as, MIPS_FN_SUB, 0x20000000, true, true);
}

static bool mips_macro_subu(MipsAsm *as) {
	return mips_macro_alu_imm(as, MIPS_FN_SUBU, MIPS_OP_ADDIU, true, true);
}

static bool mips_macro_dadd(MipsAsm *as) {
	return as->is_64 && mips_macro_alu_imm(as, 0x2c, 0x60000000, true, false);
}

static bool mips_macro_daddu(MipsAsm *as) {
	return as->is_64 && mips_macro_alu_imm(as, MIPS_FN_DADDU, MIPS_OP_DADDIU, true, false);
}

static bool mips_macro_dsub(MipsAsm *as) {
	return as->is_64 && mips_macro_alu_imm(as, MIPS_FN_DSUB, 0x60000000, true, true);
}

static bool mips_macro_dsubu(MipsAsm *as) {
	return as->is_64 && mips_macro_alu_imm(as, MIPS_FN_DSUBU, MIPS_OP_DADDIU, true, true);
}

static bool mips_macro_and(MipsAsm *as) {
	return mips_macro_alu_imm(as, 0x24, 0x30000000, false, false);
}

static bool mips_macro_or(MipsAsm *as) {
	return mips_macro_alu_imm(as, MIPS_FN_OR, MIPS_OP_ORI, false, false);
}

static bool mips_macro_xor(MipsAsm *as) {
	return mips_macro_alu_imm(as, MIPS_FN_XOR, MIPS_OP_XORI, false, false);
}

static bool mips_macro_nor(MipsAsm *as) {
	return mips_macro_alu_imm(as, MIPS_FN_NOR, 0, false, false);
}

static bool mips_macro_slt(MipsAsm *as) {
	return mips_macro_alu_imm(as, MIPS_FN_SLT, MIPS_OP_SLTI, true, false);
}

static bool mips_macro_sltu(MipsAsm *as) {
	return mips_macro_alu_imm(as, MIPS_FN_SLTU, MIPS_OP_SLTIU, true, false);
}

/**
 * \brief Set on condition: seq, sne, sge(u), sgt(u), sle(u) rd, rs, rt|imm
 *
 * - seq rd, rs, rt -> xor rd, rs, rt; sltiu rd, rd, 1
 * - sne rd, rs, rt -> xor rd, rs, rt; sltu rd, $zero, rd
 * - sgt rd, rs, rt -> slt rd, rt, rs
 * - sle rd, rs, rt -> slt rd, rt, rs; xori rd, rd, 1
 * - sge rd, rs, rt -> slt rd, rs, rt; xori rd, rd, 1
 */
static bool mips_macro_set(MipsAsm *as, char cond, bool is_unsigned) {
	ut32 rd, rs, rt;
	if (as->n_ops != 3 || !mips_gpr(as, 0, &rd) || !mips_gpr(as, 1, &rs) || !mips_macro_source(as, 2, &rt)) {
		return false;
	}
	const ut32 slt = is_unsigned ? MIPS_FN_SLTU : MIPS_FN_SLT;
	switch (cond) {
	case '=':
		return mips_emit(as, MIPS_R(MIPS_FN_XOR, rs, rt, rd, 0)) && mips_emit(as, MIPS_I(MIPS_OP_SLTIU, rd, rd, 1));
	case '!':
		return mips_emit(as, MIPS_R(MIPS_FN_XOR, rs, rt, rd, 0)) && mips_emit(as, MIPS_R(MIPS_FN_SLTU, MIPS_REG_ZERO, rd, rd, 0));
	case '>':
		return mips_emit(as, MIPS_R(slt, rt, rs, rd, 0));
	case 'l':
		return mips_emit(as, MIPS_R(slt, rt, rs, rd, 0)) && mips_emit(as, MIPS_I(MIPS_OP_XORI, rd, rd, 1));
	case 'g':
		return mips_emit(as, MIPS_R(slt, rs, rt, rd, 0)) && mips_emit(as, MIPS_I(MIPS_OP_XORI, rd, rd, 1));
	default:
		return false;
	}
}

static bool mips_macro_seq(MipsAsm *as) {
	return mips_macro_set(as, '=', false);
}

static bool mips_macro_sne(MipsAsm *as) {
	return mips_macro_set(as, '!', false);
}

static bool mips_macro_sgt(MipsAsm *as) {
	return mips_macro_set(as, '>', false);
}

static bool mips_macro_sgtu(MipsAsm *as) {
	return mips_macro_set(as, '>', true);
}

static bool mips_macro_sle(MipsAsm *as) {
	return mips_macro_set(as, 'l', false);
}

static bool mips_macro_sleu(MipsAsm *as) {
	return mips_macro_set(as, 'l', true);
}

static bool mips_macro_sge(MipsAsm *as) {
	return mips_macro_set(as, 'g', false);
}

static bool mips_macro_sgeu(MipsAsm *as) {
	return mips_macro_set(as, 'g', true);
}

/**
 * \brief Three operands division/remainder: op rd, rs, rt|imm -> div $zero, rs, rt; mflo/mfhi rd
 *
 * No check for division by zero or overflow is emitted.
 */
static bool mips_macro_divide(MipsAsm *as, ut32 fn, ut32 move, bool only_64) {
	ut32 rd, rs, rt;
	if ((only_64 && !as->is_64) || as->n_ops != 3 || !mips_gpr(as, 0, &rd) || !mips_gpr(as, 1, &rs) ||
		!mips_macro_source(as, 2, &rt)) {
		return false;
	}
	return mips_emit(as, MIPS_R(fn, rs, rt, 0, 0)) && mips_emit(as, MIPS_R(move, 0, 0, rd, 0));
}

static bool mips_macro_div(MipsAsm *as) {
	return mips_macro_divide(as, MIPS_FN_DIV, MIPS_FN_MFLO, false);
}

static bool mips_macro_divu(MipsAsm *as) {
	return mips_macro_divide(as, MIPS_FN_DIVU, MIPS_FN_MFLO, false);
}

static bool mips_macro_rem(MipsAsm *as) {
	return mips_macro_divide(as, MIPS_FN_DIV, MIPS_FN_MFHI, false);
}

static bool mips_macro_remu(MipsAsm *as) {
	return mips_macro_divide(as, MIPS_FN_DIVU, MIPS_FN_MFHI, false);
}

static bool mips_macro_ddiv(MipsAsm *as) {
	return mips_macro_divide(as, MIPS_FN_DDIV, MIPS_FN_MFLO, true);
}

static bool mips_macro_ddivu(MipsAsm *as) {
	return mips_macro_divide(as, MIPS_FN_DDIVU, MIPS_FN_MFLO, true);
}

static bool mips_macro_drem(MipsAsm *as) {
	return mips_macro_divide(as, MIPS_FN_DDIV, MIPS_FN_MFHI, true);
}

static bool mips_macro_dremu(MipsAsm *as) {
	return mips_macro_divide(as, MIPS_FN_DDIVU, MIPS_FN_MFHI, true);
}

/**
 * \brief Shift by a register: sll/srl/sra rd, rt, rs -> sllv/srlv/srav rd, rt, rs
 */
static bool mips_macro_shift(MipsAsm *as, ut32 fn) {
	ut32 rd, rt, rs;
	if (as->n_ops != 3 || !mips_gpr(as, 0, &rd) || !mips_gpr(as, 1, &rt) || !mips_gpr(as, 2, &rs)) {
		return false;
	}
	return mips_emit(as, MIPS_R(fn, rs, rt, rd, 0));
}

static bool mips_macro_sll(MipsAsm *as) {
	return mips_macro_shift(as, MIPS_FN_SLLV);
}

static bool mips_macro_srl(MipsAsm *as) {
	return mips_macro_shift(as, MIPS_FN_SRLV);
}

static bool mips_macro_sra(MipsAsm *as) {
	return mips_macro_shift(as, 0x07);
}

/**
 * \brief Rotations: rol/ror rd, rs, rt|sa
 *
 * - rol rd, rs, sa -> sll $at, rs, sa; srl rd, rs, 32 - sa; or rd, rd, $at
 * - rol rd, rs, rt -> negu $at, rt; srlv $at, rs, $at; sllv rd, rs, rt; or rd, rd, $at
 *
 * ror swaps the shift directions.
 */
static bool mips_macro_rotate(MipsAsm *as, bool left) {
	ut32 rd, rs, rt;
	st64 sa;
	if (as->n_ops != 3 || !mips_gpr(as, 0, &rd) || !mips_gpr(as, 1, &rs)) {
		return false;
	}
	const ut32 first = left ? MIPS_FN_SLL : MIPS_FN_SRL;
	const ut32 second = left ? MIPS_FN_SRL : MIPS_FN_SLL;
	if (mips_gpr(as, 2, &rt)) {
		return mips_emit(as, MIPS_R(MIPS_FN_SUBU, MIPS_REG_ZERO, rt, MIPS_REG_AT, 0)) &&
			mips_emit(as, MIPS_R(second + MIPS_FN_SLLV, MIPS_REG_AT, rs, MIPS_REG_AT, 0)) &&
			mips_emit(as, MIPS_R(first + MIPS_FN_SLLV, rt, rs, rd, 0)) &&
			mips_emit(as, MIPS_R(MIPS_FN_OR, rd, MIPS_REG_AT, rd, 0));
	} else if (!mips_imm(as, 2, 0, 31, &sa)) {
		return false;
	} else if (!sa) {
		return mips_emit(as, MIPS_R(MIPS_FN_SLL, 0, rs, rd, 0));
	}
	return mips_emit(as, MIPS_R(first, 0, rs, MIPS_REG_AT, (ut32)sa)) &&
		mips_emit(as, MIPS_R(second, 0, rs, rd, (ut32)(32 - sa))) &&
		mips_emit(as, MIPS_R(MIPS_FN_OR, rd, MIPS_REG_AT, rd, 0));
}

static bool mips_macro_rol(MipsAsm *as) {
	return mips_macro_rotate(as, true);
}

static bool mips_macro_ror(MipsAsm *as) {
	return mips_macro_rotate(as, false);
}

/* j rs -> jr rs */
static bool mips_macro_j(MipsAsm *as) {
	return mips_enc_rs(as, MIPS_R(MIPS_FN_JR, 0, 0, 0, 0));
}

/* jal rs | jal rd, rs -> jalr */
static bool mips_macro_jal(MipsAsm *as) {
	return mips_enc_jalr(as, MIPS_R(MIPS_FN_JALR, 0, 0, 0, 0));
}

/**
 * \brief Resolves the memory operand of a load/store macro: `address`, `offset(base)` or `(base)`.
 *
 * When the offset does not fit in 16 bits, $at is set to the upper part
 * (plus the base) and the returned offset is the lower part.
 *
 * \param as     The instruction being assembled
 * \param base   Set to the base register to use
 * \param offset Set to the 16 bits offset to use
 * \param extra  Additional bytes accessed after offset (the offset + extra must fit too)
 */
static bool mips_macro_memory(MipsAsm *as, ut32 *base, st64 *offset, st64 extra) {
	st64 value;
	if (!mips_integer(as, 1, &value)) {
		return false;
	}
	ut32 reg = MIPS_REG_ZERO;
	if (as->n_ops == 3) {
		if (!mips_gpr(as, 2, &reg)) {
			return false;
		}
	} else if (as->n_ops != 2) {
		return false;
	}
	if (value >= ST16_MIN && value + extra <= ST16_MAX) {
		*base = reg;
		*offset = value;
		return true;
	} else if (value < ST32_MIN || value > (st64)UT32_MAX || (as->is_64 && value > ST32_MAX)) {
		return false;
	}
	// lui $at, %hi(value); [addu $at, $at, base]; op rt, %lo(value)($at)
	const ut32 hi = (ut32)((value + 0x8000) >> 16) & 0xffff;
	if (!mips_emit(as, MIPS_I(MIPS_OP_LUI, 0, MIPS_REG_AT, hi))) {
		return false;
	} else if (reg != MIPS_REG_ZERO && !mips_emit(as, MIPS_R(as->is_64 ? MIPS_FN_DADDU : MIPS_FN_ADDU, MIPS_REG_AT, reg, MIPS_REG_AT, 0))) {
		return false;
	}
	*base = MIPS_REG_AT;
	*offset = (st16)(value & 0xffff);
	return *offset + extra <= ST16_MAX;
}

/**
 * \brief Loads/stores with an absolute address or a 32 bits offset: op rt, address | op rt, offset(base)
 */
static bool mips_macro_load_store(MipsAsm *as) {
	const MipsOp *op = NULL;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(mips_opcodes); ++i) {
		if (mips_opcodes[i].encoder == mips_enc_mem && !strcmp(mips_opcodes[i].mnemonic, as->mnemonic)) {
			op = &mips_opcodes[i];
			break;
		}
	}
	ut32 rt, base;
	st64 offset;
	if (!op || (op->only_64 && !as->is_64) || !mips_gpr(as, 0, &rt) || !mips_macro_memory(as, &base, &offset, 0)) {
		return false;
	}
	return mips_emit(as, MIPS_I(op->opcode, base, rt, offset));
}

/**
 * \brief Unaligned word load/store: ulw/usw rt, offset(base)
 *
 * - big endian:    lwl rt, offset(base); lwr rt, offset + 3(base)
 * - little endian: lwl rt, offset + 3(base); lwr rt, offset(base)
 *
 * ulw uses $at when rt is also the base register.
 */
static bool mips_macro_unaligned_word(MipsAsm *as, bool load) {
	ut32 rt, base;
	st64 offset;
	if (!mips_gpr(as, 0, &rt) || !mips_macro_memory(as, &base, &offset, 3)) {
		return false;
	}
	const ut32 left = load ? MIPS_OP_LWL : MIPS_OP_SWL;
	const ut32 right = load ? MIPS_OP_LWR : MIPS_OP_SWR;
	const st64 left_off = as->be ? offset : offset + 3;
	const st64 right_off = as->be ? offset + 3 : offset;
	const ut32 dst = load && rt == base ? MIPS_REG_AT : rt;
	if (load && dst == base) {
		// base is already $at: cannot be preserved
		return false;
	}
	if (!mips_emit(as, MIPS_I(left, base, dst, left_off)) || !mips_emit(as, MIPS_I(right, base, dst, right_off))) {
		return false;
	}
	return dst == rt || mips_emit(as, MIPS_R(as->is_64 ? MIPS_FN_DADDU : MIPS_FN_ADDU, dst, MIPS_REG_ZERO, rt, 0));
}

static bool mips_macro_ulw(MipsAsm *as) {
	return mips_macro_unaligned_word(as, true);
}

static bool mips_macro_usw(MipsAsm *as) {
	return mips_macro_unaligned_word(as, false);
}

/**
 * \brief Unaligned halfword load: ulh/ulhu rt, offset(base)
 *
 * lb(u) $at, high(base); lbu rt, low(base); sll $at, $at, 8; or rt, rt, $at
 */
static bool mips_macro_unaligned_load_half(MipsAsm *as, bool is_unsigned) {
	ut32 rt, base;
	st64 offset;
	if (!mips_gpr(as, 0, &rt) || !mips_macro_memory(as, &base, &offset, 1) || base == MIPS_REG_AT || rt == base) {
		return false;
	}
	const st64 high = as->be ? offset : offset + 1;
	const st64 low = as->be ? offset + 1 : offset;
	return mips_emit(as, MIPS_I(is_unsigned ? MIPS_OP_LBU : MIPS_OP_LB, base, MIPS_REG_AT, high)) &&
		mips_emit(as, MIPS_I(MIPS_OP_LBU, base, rt, low)) &&
		mips_emit(as, MIPS_R(MIPS_FN_SLL, 0, MIPS_REG_AT, MIPS_REG_AT, 8)) &&
		mips_emit(as, MIPS_R(MIPS_FN_OR, rt, MIPS_REG_AT, rt, 0));
}

static bool mips_macro_ulh(MipsAsm *as) {
	return mips_macro_unaligned_load_half(as, false);
}

static bool mips_macro_ulhu(MipsAsm *as) {
	return mips_macro_unaligned_load_half(as, true);
}

/**
 * \brief Unaligned halfword store: ush rt, offset(base)
 *
 * sb rt, low(base); srl $at, rt, 8; sb $at, high(base)
 */
static bool mips_macro_ush(MipsAsm *as) {
	ut32 rt, base;
	st64 offset;
	if (!mips_gpr(as, 0, &rt) || !mips_macro_memory(as, &base, &offset, 1) || base == MIPS_REG_AT) {
		return false;
	}
	const st64 high = as->be ? offset : offset + 1;
	const st64 low = as->be ? offset + 1 : offset;
	return mips_emit(as, MIPS_I(MIPS_OP_SB, base, rt, low)) &&
		mips_emit(as, MIPS_R(MIPS_FN_SRL, 0, rt, MIPS_REG_AT, 8)) &&
		mips_emit(as, MIPS_I(MIPS_OP_SB, base, MIPS_REG_AT, high));
}

// clang-format off
static const MipsMacroOp mips_macros[] = {
	{ "move",   mips_macro_move },   /// move $t1, $t2
	{ "li",     mips_macro_li },     /// li $t1, 0x12345678
	{ "dli",    mips_macro_dli },    /// dli $t1, 0x123456789abcdef0
	{ "la",     mips_macro_la },     /// la $t1, label | la $t1, 8($t2)
	{ "dla",    mips_macro_dla },    /// dla $t1, label | dla $t1, 8($t2)
	{ "b",      mips_macro_b },      /// b label
	{ "bal",    mips_macro_bal },    /// bal label
	{ "beqz",   mips_macro_beqz },   /// beqz $t1, label
	{ "bnez",   mips_macro_bnez },   /// bnez $t1, label
	{ "beq",    mips_macro_beq },    /// beq $t1, 100, label
	{ "bne",    mips_macro_bne },    /// bne $t1, 100, label
	{ "blt",    mips_macro_blt },    /// blt $t1, $t2, label
	{ "bltu",   mips_macro_bltu },   /// bltu $t1, $t2, label
	{ "bge",    mips_macro_bge },    /// bge $t1, $t2, label
	{ "bgeu",   mips_macro_bgeu },   /// bgeu $t1, $t2, label
	{ "bgt",    mips_macro_bgt },    /// bgt $t1, $t2, label
	{ "bgtu",   mips_macro_bgtu },   /// bgtu $t1, $t2, label
	{ "ble",    mips_macro_ble },    /// ble $t1, $t2, label
	{ "bleu",   mips_macro_bleu },   /// bleu $t1, $t2, label
	{ "neg",    mips_macro_neg },    /// neg $t1, $t2
	{ "negu",   mips_macro_negu },   /// negu $t1, $t2
	{ "dneg",   mips_macro_dneg },   /// dneg $t1, $t2
	{ "dnegu",  mips_macro_dnegu },  /// dnegu $t1, $t2
	{ "not",    mips_macro_not },    /// not $t1, $t2
	{ "abs",    mips_macro_abs },    /// abs $t1, $t2
	{ "dabs",   mips_macro_dabs },   /// dabs $t1, $t2
	{ "add",    mips_macro_add },    /// add $t1, $t2, 100
	{ "addu",   mips_macro_addu },   /// addu $t1, $t2, 100
	{ "sub",    mips_macro_sub },    /// sub $t1, $t2, 100
	{ "subu",   mips_macro_subu },   /// subu $t1, $t2, 100
	{ "dadd",   mips_macro_dadd },   /// dadd $t1, $t2, 100
	{ "daddu",  mips_macro_daddu },  /// daddu $t1, $t2, 100
	{ "dsub",   mips_macro_dsub },   /// dsub $t1, $t2, 100
	{ "dsubu",  mips_macro_dsubu },  /// dsubu $t1, $t2, 100
	{ "and",    mips_macro_and },    /// and $t1, $t2, 100
	{ "or",     mips_macro_or },     /// or $t1, $t2, 100
	{ "xor",    mips_macro_xor },    /// xor $t1, $t2, 100
	{ "nor",    mips_macro_nor },    /// nor $t1, $t2, 100
	{ "slt",    mips_macro_slt },    /// slt $t1, $t2, 100
	{ "sltu",   mips_macro_sltu },   /// sltu $t1, $t2, 100
	{ "seq",    mips_macro_seq },    /// seq $t1, $t2, $t3
	{ "sne",    mips_macro_sne },    /// sne $t1, $t2, $t3
	{ "sgt",    mips_macro_sgt },    /// sgt $t1, $t2, $t3
	{ "sgtu",   mips_macro_sgtu },   /// sgtu $t1, $t2, $t3
	{ "sle",    mips_macro_sle },    /// sle $t1, $t2, $t3
	{ "sleu",   mips_macro_sleu },   /// sleu $t1, $t2, $t3
	{ "sge",    mips_macro_sge },    /// sge $t1, $t2, $t3
	{ "sgeu",   mips_macro_sgeu },   /// sgeu $t1, $t2, $t3
	{ "div",    mips_macro_div },    /// div $t1, $t2, $t3
	{ "divu",   mips_macro_divu },   /// divu $t1, $t2, $t3
	{ "rem",    mips_macro_rem },    /// rem $t1, $t2, $t3
	{ "remu",   mips_macro_remu },   /// remu $t1, $t2, $t3
	{ "ddiv",   mips_macro_ddiv },   /// ddiv $t1, $t2, $t3
	{ "ddivu",  mips_macro_ddivu },  /// ddivu $t1, $t2, $t3
	{ "drem",   mips_macro_drem },   /// drem $t1, $t2, $t3
	{ "dremu",  mips_macro_dremu },  /// dremu $t1, $t2, $t3
	{ "sll",    mips_macro_sll },    /// sll $t1, $t2, $t3
	{ "srl",    mips_macro_srl },    /// srl $t1, $t2, $t3
	{ "sra",    mips_macro_sra },    /// sra $t1, $t2, $t3
	{ "rol",    mips_macro_rol },    /// rol $t1, $t2, 4
	{ "ror",    mips_macro_ror },    /// ror $t1, $t2, 4
	{ "j",      mips_macro_j },      /// j $t1
	{ "jal",    mips_macro_jal },    /// jal $t1
	{ "lb",     mips_macro_load_store }, /// lb $t1, label
	{ "lbu",    mips_macro_load_store }, /// lbu $t1, label
	{ "lh",     mips_macro_load_store }, /// lh $t1, label
	{ "lhu",    mips_macro_load_store }, /// lhu $t1, label
	{ "lw",     mips_macro_load_store }, /// lw $t1, label
	{ "lwu",    mips_macro_load_store }, /// lwu $t1, label
	{ "ld",     mips_macro_load_store }, /// ld $t1, label
	{ "sb",     mips_macro_load_store }, /// sb $t1, label
	{ "sh",     mips_macro_load_store }, /// sh $t1, label
	{ "sw",     mips_macro_load_store }, /// sw $t1, label
	{ "sd",     mips_macro_load_store }, /// sd $t1, label
	{ "ulw",    mips_macro_ulw },    /// ulw $t1, 3($t2)
	{ "usw",    mips_macro_usw },    /// usw $t1, 3($t2)
	{ "ulh",    mips_macro_ulh },    /// ulh $t1, 3($t2)
	{ "ulhu",   mips_macro_ulhu },   /// ulhu $t1, 3($t2)
	{ "ush",    mips_macro_ush },    /// ush $t1, 3($t2)
};
// clang-format on

/* ------------------------------------------------------------------------- */

/**
 * \brief Splits the instruction in mnemonic and operands.
 *
 * Operands are separated by commas and/or spaces; a memory operand `offset(base)`
 * becomes two operands (offset, base), and `(base)` becomes (0, base).
 *
 * \param as   The instruction being assembled
 * \param line The instruction (modified in place)
 * \return false when the instruction is malformed.
 */
static bool mips_tokenize(RZ_NONNULL MipsAsm *as, RZ_NONNULL char *line) {
	char *p = (char *)rz_str_trim_head_ro(line);
	as->mnemonic = p;
	while (*p && !IS_WHITECHAR(*p)) {
		*p = tolower((ut8)*p);
		p++;
	}
	if (*p) {
		*p++ = 0;
	}
	while (*p) {
		while (*p == ',' || IS_WHITECHAR(*p)) {
			p++;
		}
		if (!*p) {
			break;
		} else if (as->n_ops + 2 > RZ_ARRAY_SIZE(as->ops)) {
			return false;
		}
		char *start = p;
		while (*p && *p != ',' && *p != '(' && !IS_WHITECHAR(*p)) {
			p++;
		}
		if (*p != '(') {
			if (*p) {
				*p++ = 0;
			}
			as->ops[as->n_ops++] = start;
			continue;
		}
		// offset(base)
		*p++ = 0;
		as->ops[as->n_ops++] = *start ? start : "0";
		char *base = p;
		char *end = strchr(p, ')');
		if (!end) {
			return false;
		}
		*end = 0;
		rz_str_trim(base);
		as->ops[as->n_ops++] = base;
		p = end + 1;
	}
	return true;
}

/**
 * \brief Assembles one MIPS instruction or pseudo-instruction.
 *
 * \param line  The instruction
 * \param pc    The address of the instruction
 * \param out   Set to the encoded bytes
 * \param be    True when big endian
 * \param is_64 True when assembling for a 64 bits ISA
 * \return The size of the encoded bytes, or a value lower than 1 on failure.
 */
RZ_IPI int mips_assemble_opcode(RZ_NONNULL const char *line, ut64 pc, RZ_NONNULL RZ_OUT RzStrBuf *out, bool be, bool is_64) {
	rz_return_val_if_fail(line && out, -1);
	char *copy = rz_str_dup(line);
	if (!copy) {
		return -1;
	}
	MipsAsm as = { .pc = pc, .be = be, .is_64 = is_64 };
	if (!mips_tokenize(&as, copy) || RZ_STR_ISEMPTY(as.mnemonic)) {
		free(copy);
		return -1;
	}

	bool done = false;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(mips_opcodes) && !done; ++i) {
		const MipsOp *op = &mips_opcodes[i];
		if (strcmp(as.mnemonic, op->mnemonic) || (op->only_64 && !is_64)) {
			continue;
		}
		as.n_code = 0;
		done = op->encoder(&as, op->opcode);
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(mips_macros) && !done; ++i) {
		if (strcmp(as.mnemonic, mips_macros[i].mnemonic)) {
			continue;
		}
		as.n_code = 0;
		done = mips_macros[i].expand(&as);
	}
	free(copy);
	if (!done || !as.n_code) {
		return -1;
	}

	ut8 buffer[MIPS_MAX_INSTRUCTIONS * 4];
	for (size_t i = 0; i < as.n_code; ++i) {
		rz_write_ble32(buffer + i * 4, as.code[i], be);
	}
	const size_t size = as.n_code * 4;
	if (!rz_strbuf_setbin(out, buffer, size)) {
		return -1;
	}
	return (int)size;
}
