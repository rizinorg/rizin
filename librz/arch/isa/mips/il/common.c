// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Siddharth Mishra <admin@brightprogrammer.in>
// SPDX-License-Identifier: LGPL-3.0-only

#define MIPS_DWORD_SIZE 64
#define MIPS_WORD_SIZE  32
#define MIPS_HALF_SIZE  16
#define MIPS_BYTE_SIZE  8

#define MIPS_REG_LO "lo"
#define MIPS_REG_HI "hi"
#define MIPS_REG_RA "ra"

#define IS_ZERO_REG(idx) mips_is_zero_reg(insn, idx)
#define TRUNC64(x)       UNSIGNED(MIPS_DWORD_SIZE, x)
#define TRUNC32(x)       UNSIGNED(MIPS_WORD_SIZE, x)
#define TRUNC16(x)       UNSIGNED(MIPS_HALF_SIZE, x)
#define TRUNC8(x)        UNSIGNED(MIPS_BYTE_SIZE, x)

#define BITN(x, n)            SHIFTR0(LOGAND(x, UN(gprlen, (ut64)1 << (n - 1))), UN(gprlen, n - 1))
#define CHECK_OVERFLOW(r, sz) EQ(BITN(r, sz), BITN(DUP(r), sz - 1))
#define MIPS_REG(idx)         mips_get_reg(handle, insn, idx, gprlen)
#define MIPS_IMM(idx)         UN(gprlen, IMM(idx))
#define MIPS_IMM32(idx)       UN(32, IMM(idx))
#define MIPS_PCADDIMM(idx)    UN(gprlen, insn->address + IMM(idx)) /* returns an immediate which is PC + IMM */
#define MIPS_ZERO()           UN(gprlen, 0)
#define MIPS_LINK()           SETG(MIPS_REG_RA, UN(gprlen, mips_link_address(insn, micro))) /* link register $ra */
#define MIPS_JUMP_REG(x)      mips_jump_register(x, gprlen, micro) /* target of a jump to a register */

/**
 * This macro checks for any writes to the $zero
 * register and returns a NOP operation.
 **/
#define MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP() \
	do { \
		if (IS_ZERO_REG(0)) { \
			return NOP(); \
		} \
	} while (0)

static bool mips_is_zero_reg(const cs_insn *insn, ut32 idx) {
	const ut32 regid = REGID(idx);

	return regid == MIPS_REG_ZERO ||
		regid == MIPS_REG_ZERO_NM ||
		regid == MIPS_REG_ZERO_64;
}

/**
 * \brief Whether the operands of \p insn are at least as many as \p types, with those types.
 *
 * \param insn The instruction.
 * \param types The types of the operands, in order: r (register), i (immediate), m (memory).
 * \return true when the lifter can read the operands as it expects.
 */
static bool mips_operands(RZ_NONNULL const cs_insn *insn, RZ_NONNULL const char *types) {
	for (ut32 i = 0; types[i]; i++) {
		if (i >= OPCOUNT()) {
			return false;
		}
		mips_op_type type = insn->detail->mips.operands[i].type;
		if ((types[i] == 'r' && type != MIPS_OP_REG) ||
			(types[i] == 'i' && type != MIPS_OP_IMM) ||
			(types[i] == 'm' && type != MIPS_OP_MEM)) {
			return false;
		}
	}
	return true;
}

static RzILOpPure *mips_get_reg(const csh *handle, const cs_insn *insn, unsigned regid, ut32 gprlen) {
	if (IS_ZERO_REG(regid)) {
		return SN(gprlen, 0);
	}

	return VARG_REG(regid);
}

/**
 * \brief The address that a jump or a branch and link saves in the link register.
 *
 * It is the instruction after the delay slot: the delay slot is 32 bits, or 16 bits for the
 * instructions of microMIPS with a short one (JALS, JALRS, JALRS16, BGEZALS and BLTZALS);
 * the compact branches have none, so it is the instruction after them.
 * In microMIPS the bit 0 of the return address is set (the ISA bit: the code that returns
 * there is microMIPS), as the processor does.
 *
 * \param insn The jump or the branch.
 * \param micro True when the instruction is of microMIPS.
 * \return The return address.
 */
static ut64 mips_link_address(RZ_NONNULL const cs_insn *insn, bool micro) {
	const ut64 isa_bit = micro ? 1 : 0;
	switch (insn->id) {
	case MIPS_INS_BALC:
	case MIPS_INS_BEQZALC:
	case MIPS_INS_BNEZALC:
	case MIPS_INS_BGEZALC:
	case MIPS_INS_BGTZALC:
	case MIPS_INS_BLEZALC:
	case MIPS_INS_BLTZALC:
	case MIPS_INS_JIALC:
	case MIPS_INS_JALRC:
	case MIPS_INS_JALRC_HB:
	case MIPS_INS_MOVE_BALC:
	case MIPS_INS_BALRSC:
		return (insn->address + insn->size) | isa_bit;
	case MIPS_INS_JALS:
	case MIPS_INS_JALRS:
	case MIPS_INS_JALRS16:
	case MIPS_INS_BGEZALS:
	case MIPS_INS_BLTZALS:
		return (insn->address + insn->size + 2) | isa_bit;
	default:
		return (insn->address + insn->size + 4) | isa_bit;
	}
}

/**
 * \brief The target of a jump to the address in a register.
 *
 * In microMIPS the bit 0 of the address is the ISA bit, not part of the address (a return
 * address or a function pointer of microMIPS has it set), so it is cleared; the change of
 * ISA mode that it selects is not modeled.
 *
 * \param target The address in the register.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS.
 * \return The address of the jump.
 */
static RzILOpPure *mips_jump_register(RZ_NONNULL RZ_OWN RzILOpPure *target, const ut32 gprlen, bool micro) {
	if (!micro) {
		return target;
	}
	return LOGAND(target, UN(gprlen, ~(ut64)1));
}

/**
 * The names of the general purpose registers, by number (as in the register profile).
 */
static const char *mips_gpr_names[] = {
	"zero", "at", "v0", "v1", "a0", "a1", "a2", "a3",
	"t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
	"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
	"t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra"
};

/**
 * \brief The general purpose register after the one of an operand (i.e. s1 after s0), which
 * is the second register of LWP and SWP.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param idx The index of the register operand.
 * \return The name of the next register, or NULL when there is none.
 */
static const char *mips_next_gpr(RZ_NONNULL const csh *handle, RZ_NONNULL const cs_insn *insn, ut32 idx) {
	const char *name = REG(idx);
	if (!name) {
		return NULL;
	}
	for (size_t i = 0; i + 1 < RZ_ARRAY_SIZE(mips_gpr_names); i++) {
		if (!strcmp(name, mips_gpr_names[i])) {
			return mips_gpr_names[i + 1];
		}
	}
	return NULL;
}

/**
 * \brief Lifts the moves: rt = rs, or rt = imm (i.e. LI16, whose immediate is signed).
 *
 * The 16-bit nop of microMIPS (move zero, zero) comes without operands: it is a nop.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_move(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() < 2) {
		return NOP();
	}
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *val = NULL;

	if (IS_IMM(1)) {
		val = MIPS_IMM(1);
	} else if (IS_ZERO_REG(1)) {
		// set zero if target register is $zero
		val = SN(gprlen, 0);
	} else {
		val = MIPS_REG(1);
	}

	return SETG(rt, val);
}

static RzILOpEffect *mips_il_add(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	RzILOpPure *sum = SIGNED(gprlen, ADD(rs, rt));
	return SETG(rd, sum);
}

static RzILOpEffect *mips_il_addi(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *imm = MIPS_IMM(2);

	RzILOpPure *sum = SIGNED(gprlen, ADD(rs, imm));
	return SETG(rd, sum);
}

/**
 * \brief Lifts ADDIU: rd = rs + imm. In nanoMIPS it can have two operands: li rt, imm (the
 * alias MIPS_INS_ALIAS_LI of addiu rt, zero, imm) is rt = imm, the others rt = rt + imm.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_addiu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (OPCOUNT() == 2 && IS_IMM(1)) {
		if (insn->is_alias && insn->alias_id == MIPS_INS_ALIAS_LI) {
			return SETG(rd, MIPS_IMM(1));
		}
		return SETG(rd, ADD(VARG(rd), MIPS_IMM(1)));
	}
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *imm = MIPS_IMM(2);
	RzILOpPure *sum = ADD(rs, imm);
	return SETG(rd, sum);
}

/**
 * \brief Lifts ADDIUPC: rs = PC + imm, where the PC has the low two bits cleared (they are
 * 0 in MIPS, but a 32 bit instruction of microMIPS can be at an address that is a multiple
 * of 2 only).
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_addiupc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// LAPC is also an alias of addiupc
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rs = REG(0);
	RzILOpPure *pc_imm = UN(gprlen, (insn->address & ~(ut64)3) + IMM(1));
	return SETG(rs, pc_imm);
}

/**
 * \brief Lifts ADDIUR1SP of microMIPS: rd = sp + imm.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_addiur1sp(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "ri")) {
		return NULL;
	}
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	return SETG(REG(0), ADD(VARG("sp"), MIPS_IMM(1)));
}

/**
 * \brief Lifts ADDIUS5 of microMIPS: rd = rd + imm.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_addius5(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "ri")) {
		return NULL;
	}
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	return SETG(REG(0), ADD(MIPS_REG(0), MIPS_IMM(1)));
}

/**
 * \brief Lifts ADDIUSP of microMIPS: sp = sp + imm.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_addiusp(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "i")) {
		return NULL;
	}
	return SETG("sp", ADD(VARG("sp"), MIPS_IMM(0)));
}

static RzILOpEffect *mips_il_addu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();
	if (OPCOUNT() < 3) {
		// move
		return mips_il_move(handle, insn, gprlen);
	}

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);
	RzILOpPure *sum = ADD(rs, rt);
	return SETG(rd, sum);
}

static RzILOpEffect *mips_il_align(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Concatenate two GPRs, and extract a contiguous subset at a byte position | ALIGN rd,rs,rt,bp
	// operates on 32 bit. in 64bit mode sign extends.
	// GPR[rd] = (GPR[rt] << (8*bp)) or (GPR[rs] >> (GPRLEN-8*bp))

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);
	if (gprlen > 32) {
		rs = TRUNC32(rs);
		rt = TRUNC32(rt);
	}
	RzILOpPure *bp_8 = UN(32, IMM(3) << 3); // bp * 8
	RzILOpPure *gprlen_bp_8 = UN(32, IMM(3) << 3); // gprlen - (bp * 8)

	RzILOpPure *or = LOGOR(SHIFTL0(rt, bp_8), SHIFTR0(rs, gprlen_bp_8));
	if (gprlen > 32) {
		or = SIGNED(gprlen, or);
	}
	return SETG(rd, or);
}

static RzILOpEffect *mips_il_dalign(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Concatenate two GPRs, and extract a contiguous subset at a byte position | ALIGN rd,rs,rt,bp
	// operates on in 64 bits mode
	// GPR[rd] = (GPR[rt] << (8*bp)) or (GPR[rs] >> (GPRLEN-8*bp))

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);
	RzILOpPure *bp_8 = UN(gprlen, IMM(3) << 3); // bp * 8
	RzILOpPure *gprlen_bp_8 = UN(gprlen, IMM(3) << 3); // gprlen - (bp * 8)

	RzILOpPure *or = LOGOR(SHIFTL0(rt, bp_8), SHIFTR0(rs, gprlen_bp_8));
	return SETG(rd, or);
}

/**
 * \brief Lifts ALUIPC: rt = (PC + (imm << 16)) & ~0xffff in MIPS R6; in nanoMIPS it is
 * ((PC + 4) & ~0xfff) + (imm << 12) and capstone gives PC + (imm << 12), so it is
 * (that + 4) & ~0xfff.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param nano True when the instruction is of nanoMIPS.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_aluipc(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool nano) {
	if (!mips_operands(insn, "ri")) {
		return NULL;
	}
	// Aligned Add Upper Immediate to PC
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rs = REG(0);
	if (nano) {
		return SETG(rs, UN(gprlen, ((ut64)IMM(1) + 4) & ~(ut64)0xfff));
	}
	st64 imm = (st64)IMM(1);
	// cast required due possible left shift of negative value
	ut64 pc_imm = insn->address + (st64)((ut64)imm << 16);
	pc_imm &= 0xffffffffffff0000ull;
	return SETG(rs, UN(gprlen, pc_imm));
}

static RzILOpEffect *mips_il_and(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);
	RzILOpPure *and = LOGAND(rs, rt);
	return SETG(rd, and);
}

static RzILOpEffect *mips_il_andi(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *imm = MIPS_IMM(2);
	RzILOpPure *and = LOGAND(rs, imm);
	return SETG(rd, and);
}

static RzILOpEffect *mips_il_aui(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Add Upper Immediate signed
	// AUI is a 32 gpr instruction, so when in 64 gpr mode, the result
	// is sign extended as if a 32-bits signed address.
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	st64 imm = (st64)IMM(2);
	// cast required due possible left shift of negative value
	imm = (st64)((ut64)imm << 16);

	if (IS_ZERO_REG(1)) {
		return SETG(rt, SN(gprlen, imm));
	}

	RzILOpPure *rs = MIPS_REG(1);
	if (gprlen > 32) {
		rs = TRUNC32(rs);
	}

	RzILOpPure *add = ADD(rs, SN(32, imm));
	if (gprlen > 32) {
		add = SIGNED(gprlen, add);
	}
	return SETG(rt, add);
}

static RzILOpEffect *mips_il_daui(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Add Upper Immediate signed
	// DAUI is a 64 gpr instruction
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	st64 imm = (st64)IMM(2);
	// cast required due possible left shift of negative value
	imm = (st64)((ut64)imm << 16);

	if (IS_ZERO_REG(1)) {
		return SETG(rt, SN(gprlen, imm));
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *add = ADD(rs, SN(gprlen, imm));
	return SETG(rt, add);
}

static RzILOpEffect *mips_il_dahi(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Add Higher Immediate
	// DAUI is a 64 gpr instruction
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	st64 imm = (st64)IMM(2);
	// cast required due possible left shift of negative value
	imm = (st64)((ut64)imm << 32);

	if (IS_ZERO_REG(1)) {
		return SETG(rt, SN(gprlen, imm));
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *add = ADD(rs, SN(gprlen, imm));
	return SETG(rt, add);
}

static RzILOpEffect *mips_il_dati(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Add Top Immediate
	// DAUI is a 64 gpr instruction
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	st64 imm = (st64)IMM(2);
	// cast required due possible left shift of negative value
	imm = (st64)((ut64)imm << 48);

	if (IS_ZERO_REG(1)) {
		return SETG(rt, SN(gprlen, imm));
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *add = ADD(rs, SN(gprlen, imm));
	return SETG(rt, add);
}

static RzILOpEffect *mips_il_auipc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Add Upper Immediate to PC
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rs = REG(0);
	st64 imm = (st64)IMM(1);
	// cast required due possible left shift of negative value
	ut64 pc_imm = insn->address + (st64)((ut64)imm << 16);
	return SETG(rs, SN(gprlen, pc_imm));
}

static RzILOpEffect *mips_il_b(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *target = MIPS_IMM(0);
	return JMP(target);
}

/**
 * \brief Lifts BAL and BALC: ra = return address, then jumps to the target.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_bal(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	if (!mips_operands(insn, "i")) {
		return NULL;
	}
	RzILOpPure *jump_target = MIPS_IMM(0);
	RzILOpEffect *link_op = MIPS_LINK();
	RzILOpEffect *jmp_op = JMP(jump_target);
	return SEQ2(link_op, jmp_op);
}

static RzILOpEffect *mips_il_beqz(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *target = MIPS_IMM(1);
	if (IS_ZERO_REG(0)) {
		// always taken
		return JMP(target);
	}

	RzILOpPure *rs = MIPS_REG(0);
	return BRANCH(IS_ZERO(rs), JMP(target), NOP());
}

/**
 * \brief Lifts BEQZALC: when rs == 0, ra = return address and jumps to the target.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_beqzalc(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	if (OPCOUNT() == 1) {
		return mips_il_bal(handle, insn, gprlen, micro);
	}
	if (!mips_operands(insn, "ri")) {
		return NULL;
	}
	if (IS_ZERO_REG(0)) {
		// the condition holds for $zero: always taken
		return SEQ2(MIPS_LINK(), JMP(MIPS_IMM(1)));
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *jump_target = MIPS_IMM(1);
	RzILOpEffect *link_op = MIPS_LINK();
	RzILOpEffect *jmp_op = JMP(jump_target);
	return BRANCH(IS_ZERO(rs), SEQ2(link_op, jmp_op), NOP());
}

static RzILOpEffect *mips_il_beq(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() == 1) {
		return mips_il_b(handle, insn, gprlen);
	} else if (OPCOUNT() == 2) {
		return mips_il_beqz(handle, insn, gprlen);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *target = MIPS_IMM(2);

	return BRANCH(EQ(rs, rt), JMP(target), NOP());
}

static RzILOpEffect *mips_il_bgec(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() == 1) {
		return mips_il_b(handle, insn, gprlen);
	}

	RzILOpPure *target = MIPS_IMM(2);
	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);

	return BRANCH(SGE(rs, rt), JMP(target), NOP());
}

static RzILOpEffect *mips_il_bgez(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() == 1) {
		return mips_il_b(handle, insn, gprlen);
	}

	RzILOpPure *target = MIPS_IMM(1);
	if (IS_ZERO_REG(0)) {
		return JMP(target);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();

	return BRANCH(SGE(rs, zero), JMP(target), NOP());
}

/**
 * \brief Lifts BGEZAL (and BGEZALL, BGEZALS): when rs >= 0, ra = return address and jumps to the target.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_bgezal(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	if (OPCOUNT() == 1) {
		return mips_il_bal(handle, insn, gprlen, micro);
	}
	if (!mips_operands(insn, "ri")) {
		return NULL;
	}
	if (IS_ZERO_REG(0)) {
		// the condition holds for $zero: always taken
		return SEQ2(MIPS_LINK(), JMP(MIPS_IMM(1)));
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();
	RzILOpPure *jump_target = MIPS_IMM(1);
	RzILOpEffect *link_op = MIPS_LINK();
	RzILOpEffect *jmp_op = JMP(jump_target);
	return BRANCH(SGE(rs, zero), SEQ2(link_op, jmp_op), NOP());
}

/**
 * \brief Lifts BGTZALC: when rs > 0, ra = return address and jumps to the target.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_bgtzalc(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	if (OPCOUNT() == 1) {
		return mips_il_bal(handle, insn, gprlen, micro);
	}
	if (!mips_operands(insn, "ri")) {
		return NULL;
	}
	if (IS_ZERO_REG(0)) {
		// the condition never holds for $zero
		return NOP();
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();
	RzILOpPure *jump_target = MIPS_IMM(1);
	RzILOpEffect *link_op = MIPS_LINK();
	RzILOpEffect *jmp_op = JMP(jump_target);
	return BRANCH(SGT(rs, zero), SEQ2(link_op, jmp_op), NOP());
}

static RzILOpEffect *mips_il_bgtz(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (IS_ZERO_REG(0)) {
		// never taken
		return NOP();
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();
	RzILOpPure *target = MIPS_IMM(1);

	return BRANCH(SGT(rs, zero), JMP(target), NOP());
}

static RzILOpEffect *mips_il_blez(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() == 1) {
		return mips_il_b(handle, insn, gprlen);
	}

	RzILOpPure *target = MIPS_IMM(1);
	if (IS_ZERO_REG(0)) {
		return JMP(target);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();

	return BRANCH(SLE(rs, zero), JMP(target), NOP());
}

static RzILOpEffect *mips_il_bltc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (IS_ZERO_REG(0)) {
		// never taken
		return NOP();
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *target = MIPS_IMM(2);

	return BRANCH(SLT(rs, rt), JMP(target), NOP());
}

static RzILOpEffect *mips_il_bltz(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (IS_ZERO_REG(0)) {
		// never taken
		return NOP();
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();
	RzILOpPure *target = MIPS_IMM(1);

	return BRANCH(SLT(rs, zero), JMP(target), NOP());
}

/**
 * \brief Lifts BLTZAL (and BLTZALL, BLTZALS): when rs < 0, ra = return address and jumps to the target.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_bltzal(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	if (!mips_operands(insn, "ri")) {
		return NULL;
	}
	if (IS_ZERO_REG(0)) {
		return NOP();
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();
	RzILOpPure *jump_target = MIPS_IMM(1);
	RzILOpEffect *link_op = MIPS_LINK();
	RzILOpEffect *jmp_op = JMP(jump_target);
	return BRANCH(SLT(rs, zero), SEQ2(link_op, jmp_op), NOP());
}

/**
 * \brief Lifts BLEZALC: when rs <= 0, ra = return address and jumps to the target.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_blezalc(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	if (!mips_operands(insn, "ri")) {
		return NULL;
	}
	if (IS_ZERO_REG(0)) {
		return NOP();
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();
	RzILOpPure *jump_target = MIPS_IMM(1);
	RzILOpEffect *link_op = MIPS_LINK();
	RzILOpEffect *jmp_op = JMP(jump_target);
	return BRANCH(SLE(rs, zero), SEQ2(link_op, jmp_op), NOP());
}

static RzILOpEffect *mips_il_bnez(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (IS_ZERO_REG(0)) {
		// never taken
		return NOP();
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *target = MIPS_IMM(1);

	return BRANCH(NON_ZERO(rs), JMP(target), NOP());
}

/**
 * \brief Lifts BNEZALC: when rs != 0, ra = return address and jumps to the target.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_bnezalc(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	if (OPCOUNT() == 1) {
		return mips_il_bal(handle, insn, gprlen, micro);
	}
	if (!mips_operands(insn, "ri")) {
		return NULL;
	}
	if (IS_ZERO_REG(0)) {
		// the condition never holds for $zero
		return NOP();
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *jump_target = MIPS_IMM(1);
	RzILOpEffect *link_op = MIPS_LINK();
	RzILOpEffect *jmp_op = JMP(jump_target);
	return BRANCH(NON_ZERO(rs), SEQ2(link_op, jmp_op), NOP());
}

static RzILOpEffect *mips_il_bne(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() < 3) {
		return mips_il_bnez(handle, insn, gprlen);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *target = MIPS_IMM(2);

	return BRANCH(NE(rs, rt), JMP(target), NOP());
}

static RzILOpEffect *mips_il_bitswap(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Swaps (reverses) bits in each byte
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_bovc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Branch on Overflow
	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *target = MIPS_IMM(2);

	RzILOpPure *sum = SIGNED(gprlen, ADD(rs, rt));
	RzILOpPure *overflow = CHECK_OVERFLOW(sum, gprlen);
	return BRANCH(overflow, JMP(target), NOP());
}

static RzILOpEffect *mips_il_clo(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Count Leading Ones in Word
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_clz(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Count Leading Zeros in Word
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_div(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	size_t offset = 0;
	if (OPCOUNT() > 2 && IS_ZERO_REG(0)) {
		// handle mips revision 2 ot 5 format
		offset = 1;
	}
	RzILOpPure *rs = MIPS_REG(offset + 0);
	RzILOpPure *rt = MIPS_REG(offset + 1);

	RzILOpPure *quotient = SDIV(DUP(rs), DUP(rt));
	RzILOpPure *remainder = SMOD(rs, rt);

	RzILOpEffect *set_lo = SETG(MIPS_REG_LO, quotient);
	RzILOpEffect *set_hi = SETG(MIPS_REG_HI, remainder);
	return SEQ2(set_lo, set_hi);
}

static RzILOpEffect *mips_il_divu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	size_t offset = 0;
	if (OPCOUNT() > 2 && IS_ZERO_REG(0)) {
		// handle mips revision 2 ot 5 format
		offset = 1;
	}
	RzILOpPure *rs = MIPS_REG(offset + 0);
	RzILOpPure *rt = MIPS_REG(offset + 1);

	RzILOpPure *quotient = DIV(DUP(rs), DUP(rt));
	RzILOpPure *remainder = MOD(rs, rt);

	RzILOpEffect *set_lo = SETG(MIPS_REG_LO, quotient);
	RzILOpEffect *set_hi = SETG(MIPS_REG_HI, remainder);
	return SEQ2(set_lo, set_hi);
}

static RzILOpEffect *mips_il_ext(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Extract Bit Field (EXT rt, rs, pos, size)
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *pos = MIPS_IMM32(2); // EXTRACT64 requires 32 bit value.
	RzILOpPure *size = MIPS_IMM32(3); // EXTRACT64 requires 32 bit value.
	RzILOpPure *extract = NULL;
	if (gprlen > 32) {
		extract = EXTRACT64(rs, pos, size);
	} else {
		extract = EXTRACT32(rs, pos, size);
	}
	return SETG(rt, extract);
}

static RzILOpEffect *mips_il_ins(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Insert Bit Field (INS rt, rs, pos, size)
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rt = MIPS_REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *pos = MIPS_IMM32(2); // DEPOSIT64 requires 32 bit value
	RzILOpPure *size = MIPS_IMM32(3); // DEPOSIT64 requires 32 bit value

	RzILOpPure *deposit = NULL;
	if (gprlen > 32) {
		deposit = DEPOSIT64(rt, pos, size, rs);
	} else {
		deposit = DEPOSIT32(rt, pos, size, rs);
	}
	return SETG(REG(0), deposit);
}

static RzILOpEffect *mips_il_j(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *target = MIPS_IMM(0);
	return JMP(target);
}

/**
 * \brief Lifts JAL and JALS: ra = return address, then jumps to the target.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_jal(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	if (!mips_operands(insn, "i")) {
		return NULL;
	}
	RzILOpPure *jump_target = MIPS_IMM(0);
	RzILOpEffect *link_op = MIPS_LINK();
	RzILOpEffect *jmp_op = JMP(jump_target);
	return SEQ2(link_op, jmp_op);
}

/**
 * \brief Lifts JALR and its versions (JALRC, JALRS, JALRS16, ...): rd (ra when it is not given) = return address, then jumps to rs.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_jalr(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	RzILOpEffect *link_op = NULL;
	RzILOpPure *jump_target = NULL;
	if (!mips_operands(insn, OPCOUNT() < 2 ? "r" : "rr")) {
		return NULL;
	}
	if (OPCOUNT() < 2) {
		link_op = MIPS_LINK();
		jump_target = MIPS_JUMP_REG(MIPS_REG(0));
	} else {
		link_op = SETG(REG(0), UN(gprlen, mips_link_address(insn, micro)));
		jump_target = MIPS_JUMP_REG(MIPS_REG(1));
	}

	RzILOpEffect *jmp_op = JMP(jump_target);
	return SEQ2(link_op, jmp_op);
}

/**
 * \brief Lifts JALX: ra = return address, then jumps to the target, whose ISA mode is the other one (not modeled).
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_jalx(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	if (!mips_operands(insn, "i")) {
		return NULL;
	}
	// Jump and Link Exchange
	// TODO: handle change of isamode: ISAMode = !ISAMode
	RzILOpPure *jump_target = MIPS_IMM(0);
	RzILOpEffect *link_op = MIPS_LINK();
	RzILOpEffect *jmp_op = JMP(jump_target);
	return SEQ2(link_op, jmp_op);
}

/**
 * \brief Lifts JIALC: ra = return address, then jumps to rt + offset.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_jialc(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	if (!mips_operands(insn, "ri")) {
		return NULL;
	}
	// Jump Indexed and Link, Compact
	RzILOpPure *jump_target = MIPS_REG(0);
	RzILOpPure *jump_offset = MIPS_IMM(1);
	RzILOpEffect *link_op = MIPS_LINK();
	RzILOpEffect *jmp_op = JMP(MIPS_JUMP_REG(ADD(jump_target, jump_offset)));
	return SEQ2(link_op, jmp_op);
}

/**
 * \brief Lifts JIC: jumps to rt + offset.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_jic(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	if (!mips_operands(insn, "ri")) {
		return NULL;
	}
	// Jump Indexed, Compact
	RzILOpPure *jump_target = MIPS_REG(0);
	if (IMM(1) == 0) {
		return JMP(MIPS_JUMP_REG(jump_target));
	}
	RzILOpPure *jump_offset = MIPS_IMM(1);
	return JMP(MIPS_JUMP_REG(ADD(jump_target, jump_offset)));
}

/**
 * \brief Lifts JR and its versions (JRC, JR16, JRC16, JR_HB): jumps to rs.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_jr(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	if (!mips_operands(insn, "r")) {
		return NULL;
	}
	RzILOpPure *target = MIPS_REG(0);
	return JMP(MIPS_JUMP_REG(target));
}

/**
 * \brief Lifts JRADDIUSP and JRCADDIUSP of microMIPS: sp = sp + imm, then jumps to ra.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param micro True when the instruction is of microMIPS (see mips_link_address() and
 * mips_jump_register()).
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_jraddiusp(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool micro) {
	if (!mips_operands(insn, "i")) {
		return NULL;
	}
	RzILOpEffect *stack = SETG("sp", ADD(VARG("sp"), MIPS_IMM(0)));
	return SEQ2(stack, JMP(MIPS_JUMP_REG(VARG(MIPS_REG_RA))));
}

static RzILOpEffect *mips_il_lb(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	RzILOpPure *byte = SIGNED(gprlen, LOADW(MIPS_BYTE_SIZE, memaddr));
	return SETG(rt, byte);
}

static RzILOpEffect *mips_il_lbu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	RzILOpPure *byte = UNSIGNED(gprlen, LOADW(MIPS_BYTE_SIZE, memaddr));
	return SETG(rt, byte);
}

static RzILOpEffect *mips_il_ld(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	return SETG(rt, LOADW(MIPS_DWORD_SIZE, memaddr));
}

static RzILOpEffect *mips_il_ldpc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Doubleword PC-relative
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	ut64 address = (insn->address & (~0x7ull));
	// ensure it's sign extended.
	address += (st64)IMM(1);

	RzILOpPure *memaddr = UN(gprlen, address);
	return SETG(REG(0), LOADW(MIPS_DWORD_SIZE, memaddr));
}

static RzILOpEffect *mips_il_lh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	RzILOpPure *byte = SIGNED(gprlen, LOADW(MIPS_HALF_SIZE, memaddr));
	return SETG(rt, byte);
}

static RzILOpEffect *mips_il_lhu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	RzILOpPure *byte = UNSIGNED(gprlen, LOADW(MIPS_HALF_SIZE, memaddr));
	return SETG(rt, byte);
}

static RzILOpEffect *mips_il_lui(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	ut64 imm = IMM(1);
	imm <<= 16u;

	return SETG(rt, SN(gprlen, imm));
}

static RzILOpEffect *mips_il_lw(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	RzILOpPure *res = LOADW(MIPS_WORD_SIZE, memaddr);
	if (gprlen > 32) {
		res = SIGNED(gprlen, res);
	}
	return SETG(rt, res);
}

/**
 * \brief The 32 bit word loaded by the load instructions in a register: sign extended when
 * the registers are 64 bits.
 *
 * \param memaddr The address of the word.
 * \param gprlen The size of the general purpose registers.
 * \return The value of the register.
 */
static RzILOpPure *mips_load_word(RZ_NONNULL RzILOpPure *memaddr, const ut32 gprlen) {
	RzILOpPure *res = LOADW(MIPS_WORD_SIZE, memaddr);
	if (gprlen > 32) {
		return SIGNED(gprlen, res);
	}
	return res;
}

/**
 * \brief The 32 bit word stored by the store instructions from a register.
 *
 * \param name The name of the register.
 * \param gprlen The size of the general purpose registers.
 * \return The word.
 */
static RzILOpPure *mips_store_word(RZ_NONNULL const char *name, const ut32 gprlen) {
	if (!strcmp(name, "zero")) {
		return UN(MIPS_WORD_SIZE, 0);
	}
	RzILOpPure *rt = VARG(name);
	if (gprlen > 32) {
		return TRUNC32(rt);
	}
	return rt;
}

/**
 * \brief The value of a register, by name: 0 for zero.
 *
 * \param name The name of the register.
 * \param gprlen The size of the general purpose registers.
 * \return The value.
 */
static RzILOpPure *mips_gpr_value(RZ_NONNULL const char *name, const ut32 gprlen) {
	if (strcmp(name, "zero")) {
		return VARG(name);
	}
	return UN(gprlen, 0);
}

/**
 * \brief Lifts the indexed loads and stores of nanoMIPS: rd, index(base), whose address is
 * base + index, or base + index * size for the scaled ones (i.e. LWXS, LHXS, SWXS).
 *
 * Capstone gives the index register as the displacement of the memory operand (its id).
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param bits The size of the memory access (8, 16 or 32).
 * \param sign True when the loaded value is sign extended.
 * \param scaled True when the index is multiplied by the size of the access.
 * \param load True for a load, false for a store.
 * \return The IL of the instruction, or NULL when the operands are not known.
 */
static RzILOpEffect *mips_il_indexed(const csh *handle, const cs_insn *insn, const ut32 gprlen, ut32 bits, bool sign, bool scaled, bool load) {
	if (OPCOUNT() != 2 || !IS_REG(0) || !IS_MEM(1)) {
		return NULL;
	}
	const char *rd = REG(0);
	const char *base = MEMBASE(1);
	const char *index = cs_reg_name(*handle, (unsigned int)insn->detail->mips.operands[1].mem.disp);
	if (!rd || !base || !index) {
		return NULL;
	}
	RzILOpPure *offset = mips_gpr_value(index, gprlen);
	if (scaled && bits > 8) {
		offset = SHIFTL0(offset, UN(8, bits == 32 ? 2 : 1));
	}
	RzILOpPure *memaddr = ADD(mips_gpr_value(base, gprlen), offset);
	if (!load) {
		RzILOpPure *value = mips_gpr_value(rd, gprlen);
		if (bits < gprlen) {
			value = UNSIGNED(bits, value);
		}
		return STOREW(memaddr, value);
	}
	if (!strcmp(rd, "zero")) {
		rz_il_op_pure_free(memaddr);
		return NOP();
	}
	RzILOpPure *value = LOADW(bits, memaddr);
	if (bits < gprlen && sign) {
		value = SIGNED(gprlen, value);
	} else if (bits < gprlen) {
		value = UNSIGNED(gprlen, value);
	}
	return SETG(rd, value);
}

/**
 * \brief Lifts LWXS of microMIPS and nanoMIPS: rd = word at base + index * 4.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_lwxs(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() == 2) {
		// nanoMIPS: lwxs rd, index(base)
		return mips_il_indexed(handle, insn, gprlen, MIPS_WORD_SIZE, true, true, true);
	}
	if (!mips_operands(insn, "rrr")) {
		return NULL;
	}
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *index = SHIFTL0(MIPS_REG(1), UN(8, 2));
	RzILOpPure *memaddr = ADD(MIPS_REG(2), index);
	return SETG(REG(0), mips_load_word(memaddr, gprlen));
}

/**
 * \brief Lifts LWP and SWP of microMIPS, which load or store a register and the next one (i.e.
 * s0 and s1) at the address and at the address + 4.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param load True for LWP, false for SWP.
 * \return The IL of the instruction, or NULL when there is no next register.
 */
static RzILOpEffect *mips_il_pair(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool load) {
	if (!mips_operands(insn, "rm")) {
		return NULL;
	}
	const char *first = REG(0);
	const char *second = mips_next_gpr(handle, insn, 0);
	if (!first || !second) {
		return NULL;
	}

	// the address is computed before the loads, which may write its base
	RzILOpEffect *address = SETL("addr", ADD(VARG_MEMBASE(1), SN(gprlen, MEMOFFSET(1))));
	RzILOpPure *next = ADD(VARL("addr"), UN(gprlen, 4));
	if (!load) {
		RzILOpEffect *store_first = STOREW(VARL("addr"), mips_store_word(first, gprlen));
		return SEQ3(address, store_first, STOREW(next, mips_store_word(second, gprlen)));
	}
	RzILOpEffect *load_first = NULL;
	if (!strcmp(first, "zero")) {
		load_first = NOP();
	} else {
		load_first = SETG(first, mips_load_word(VARL("addr"), gprlen));
	}
	return SEQ3(address, load_first, SETG(second, mips_load_word(next, gprlen)));
}

/**
 * \brief Lifts LWM16, SWM16, LWM32 and SWM32 of microMIPS, which load or store the registers
 * of the list (i.e. s0, s1, ra) at consecutive words, from the address.
 *
 * The list is made of the register operands and the address is the memory operand which
 * follows them; capstone gives a wrong memory operand to LWM32 and SWM32 (no base and the
 * id of the base register as its displacement), so the base and the offset of these ones
 * are decoded from the instruction (POOL32B: the base in the bits 16..20 and the signed
 * offset in the bits 0..11).
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param big_endian True when the instruction is big endian.
 * \param load True for the loads, false for the stores.
 * \return The IL of the instruction, or NULL when it cannot be decoded.
 */
static RzILOpEffect *mips_il_multiple(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool big_endian, bool load) {
	ut32 count = OPCOUNT();
	if (count < 2 || !IS_MEM(count - 1)) {
		return NULL;
	}

	RzILOpPure *base = NULL;
	st64 offset = 0;
	if (insn->id == MIPS_INS_LWM32 || insn->id == MIPS_INS_SWM32) {
		if (insn->size != 4) {
			return NULL;
		}
		ut32 word = ((ut32)rz_read_ble16(insn->bytes, big_endian) << 16) | rz_read_ble16(insn->bytes + 2, big_endian);
		ut32 number = (word >> 16) & 0x1f;
		if (number) {
			base = VARG(mips_gpr_names[number]);
		} else {
			base = UN(gprlen, 0);
		}
		offset = (st64)((word & 0xfff) ^ 0x800) - 0x800;
	} else {
		base = VARG_MEMBASE(count - 1);
		offset = MEMOFFSET(count - 1);
	}

	// the address is computed before the loads, which may write its base
	RzILOpEffect *effect = SETL("addr", ADD(base, SN(gprlen, offset)));
	for (ut32 i = 0; i + 1 < count; i++) {
		const char *name = IS_REG(i) ? REG(i) : NULL;
		if (!name) {
			rz_il_op_effect_free(effect);
			return NULL;
		}
		RzILOpPure *memaddr = ADD(VARL("addr"), UN(gprlen, (ut64)i * 4));
		RzILOpEffect *access = NULL;
		if (!load) {
			access = STOREW(memaddr, mips_store_word(name, gprlen));
		} else if (!strcmp(name, "zero")) {
			rz_il_op_pure_free(memaddr);
			continue;
		} else {
			access = SETG(name, mips_load_word(memaddr, gprlen));
		}
		effect = SEQ2(effect, access);
	}
	return effect;
}

/**
 * The names of the general purpose registers of nanoMIPS by number, as capstone names them
 * (the names of the nanoMIPS ABI).
 */
static const char *nanomips_gpr_names[] = {
	"zero", "at", "t4", "t5", "a0", "a1", "a2", "a3",
	"a4", "a5", "a6", "a7", "t0", "t1", "t2", "t3",
	"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
	"t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra"
};

/**
 * \brief Lifts LWM, SWM, UALWM and UASWM of nanoMIPS: rt, offset(rs), count.
 *
 * They load or store count (1 to 8) registers at consecutive words, from rs + offset (the
 * UA versions allow an unaligned address, which makes no difference here). The registers
 * are the ones numbered from rt, where the one after r31 (ra) is r16 (s0); SWM of rt = zero
 * stores zero in every word.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param load True for LWM and UALWM, false for SWM and UASWM.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_nanomips_multiple(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool load) {
	if (OPCOUNT() != 3 || !IS_REG(0) || !IS_MEM(1) || !IS_IMM(2)) {
		return NULL;
	}
	const char *rt = REG(0);
	const st64 count = IMM(2);
	if (!rt || count < 1 || count > 8) {
		return NULL;
	}
	size_t first = RZ_ARRAY_SIZE(nanomips_gpr_names);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(nanomips_gpr_names); i++) {
		if (!strcmp(rt, nanomips_gpr_names[i])) {
			first = i;
			break;
		}
	}
	if (first >= RZ_ARRAY_SIZE(nanomips_gpr_names)) {
		return NULL;
	}

	// the address is computed before the loads, which may write its base
	RzILOpEffect *effect = SETL("addr", ADD(VARG_MEMBASE(1), SN(gprlen, MEMOFFSET(1))));
	for (st64 i = 0; i < count; i++) {
		size_t number = first + (size_t)i;
		if (number > 31) {
			number -= 16;
		}
		if (!load && first == 0) {
			number = 0;
		}
		const char *name = nanomips_gpr_names[number];
		RzILOpPure *memaddr = ADD(VARL("addr"), UN(gprlen, (ut64)i * 4));
		RzILOpEffect *access = NULL;
		if (!load) {
			access = STOREW(memaddr, mips_store_word(name, gprlen));
		} else if (!number) {
			rz_il_op_pure_free(memaddr);
			continue;
		} else {
			access = SETG(name, mips_load_word(memaddr, gprlen));
		}
		effect = SEQ2(effect, access);
	}
	return effect;
}

/**
 * \brief Lifts the compact branches of nanoMIPS which compare a register with an unsigned
 * immediate: BEQIC, BNEIC, BGEIC, BGEIUC, BLTIC and BLTIUC (rt, imm, target).
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_branch_imm(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "rii")) {
		return NULL;
	}
	if (OPCOUNT() != 3 || !IS_IMM(1) || !IS_IMM(2)) {
		return NULL;
	}
	RzILOpPure *rt = MIPS_REG(0);
	RzILOpPure *imm = MIPS_IMM(1);
	RzILOpPure *cond = NULL;
	switch (insn->id) {
	case MIPS_INS_BEQIC:
		cond = EQ(rt, imm);
		break;
	case MIPS_INS_BNEIC:
		cond = INV(EQ(rt, imm));
		break;
	case MIPS_INS_BGEIC:
		cond = SGE(rt, imm);
		break;
	case MIPS_INS_BGEIUC:
		cond = UGE(rt, imm);
		break;
	case MIPS_INS_BLTIC:
		cond = SLT(rt, imm);
		break;
	default: // MIPS_INS_BLTIUC
		cond = ULT(rt, imm);
		break;
	}
	return BRANCH(cond, JMP(MIPS_IMM(2)), NOP());
}

/**
 * \brief Lifts BBEQZC and BBNEZC of nanoMIPS: jumps to the target when the bit of rt is 0
 * (or is not 0).
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_branch_bit(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "rii")) {
		return NULL;
	}
	if (OPCOUNT() != 3 || !IS_IMM(1) || !IS_IMM(2) || IMM(1) < 0 || IMM(1) >= gprlen) {
		return NULL;
	}
	RzILOpPure *bit = IS_ZERO(LOGAND(MIPS_REG(0), UN(gprlen, 1ull << IMM(1))));
	if (insn->id != MIPS_INS_BBEQZC) {
		bit = INV(bit);
	}
	return BRANCH(bit, JMP(MIPS_IMM(2)), NOP());
}

/**
 * \brief Lifts BRSC and BALRSC of nanoMIPS, the jumps of the switches: PC + 4 + (rs << 1),
 * and BALRSC sets rt (when it is not zero) to the return address.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_brsc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	const ut32 rs = insn->id == MIPS_INS_BALRSC ? 1 : 0;
	if (OPCOUNT() != rs + 1 || !IS_REG(0) || !IS_REG(rs)) {
		return NULL;
	}
	RzILOpPure *next = UN(gprlen, insn->address + insn->size);
	RzILOpEffect *jump = JMP(ADD(next, SHIFTL0(MIPS_REG(rs), UN(8, 1))));
	if (!rs || IS_ZERO_REG(0)) {
		return jump;
	}
	return SEQ2(SETG(REG(0), UN(gprlen, mips_link_address(insn, false))), jump);
}

/**
 * \brief Lifts SAVE of nanoMIPS: frame, registers. The registers are stored below sp, the
 * first at sp - 4, the next at sp - 8 and so on, then sp = sp - frame.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_save(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() < 1 || !IS_IMM(0)) {
		return NULL;
	}
	RzILOpEffect *effect = NULL;
	for (ut32 i = 1; i < OPCOUNT(); i++) {
		const char *name = IS_REG(i) ? REG(i) : NULL;
		if (!name) {
			rz_il_op_effect_free(effect);
			return NULL;
		}
		RzILOpPure *memaddr = SUB(VARG("sp"), UN(gprlen, (ut64)i * 4));
		RzILOpEffect *store = STOREW(memaddr, mips_store_word(name, gprlen));
		if (effect) {
			effect = SEQ2(effect, store);
		} else {
			effect = store;
		}
	}
	RzILOpEffect *stack = SETG("sp", SUB(VARG("sp"), UN(gprlen, (ut64)IMM(0))));
	if (!effect) {
		return stack;
	}
	return SEQ2(effect, stack);
}

/**
 * \brief Lifts RESTORE and RESTORE.JRC of nanoMIPS: frame, registers. They load the
 * registers saved by SAVE with the same frame (the first at sp + frame - 4, the next at
 * sp + frame - 8 and so on), then sp = sp + frame; RESTORE.JRC then returns (jumps to ra).
 * When the registers include sp, its value before the loads is kept in a local variable:
 * the loads after the one of sp and the new sp use it.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \param ret True for RESTORE.JRC.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_restore(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool ret) {
	if (OPCOUNT() < 1 || !IS_IMM(0)) {
		return NULL;
	}
	const ut64 frame = (ut64)IMM(0);
	bool restores_sp = false;
	for (ut32 i = 1; i < OPCOUNT(); i++) {
		const char *name = IS_REG(i) ? REG(i) : NULL;
		if (!name) {
			return NULL;
		}
		if (!strcmp(name, "sp")) {
			restores_sp = true;
		}
	}
	// when sp is restored, the loads after it and the new sp use its value before them
	RzILOpEffect *effect = NULL;
	const char *base = "sp";
	if (restores_sp) {
		effect = SETL("sp_base", VARG("sp"));
		base = "sp_base";
	}
	for (ut32 i = 1; i < OPCOUNT(); i++) {
		const char *name = REG(i);
		if (!strcmp(name, "zero")) {
			continue;
		}
		RzILOpPure *memaddr = NULL;
		if (restores_sp) {
			memaddr = ADD(VARL(base), UN(gprlen, frame - (ut64)i * 4));
		} else {
			memaddr = ADD(VARG(base), UN(gprlen, frame - (ut64)i * 4));
		}
		RzILOpEffect *load = SETG(name, mips_load_word(memaddr, gprlen));
		if (effect) {
			effect = SEQ2(effect, load);
		} else {
			effect = load;
		}
	}
	RzILOpEffect *stack = NULL;
	if (restores_sp) {
		stack = SETG("sp", ADD(VARL(base), UN(gprlen, frame)));
	} else {
		stack = SETG("sp", ADD(VARG(base), UN(gprlen, frame)));
	}
	if (effect) {
		effect = SEQ2(effect, stack);
	} else {
		effect = stack;
	}
	if (!ret) {
		return effect;
	}
	return SEQ2(effect, JMP(VARG(MIPS_REG_RA)));
}

/**
 * \brief Lifts MOVE.BALC of nanoMIPS: rd = rt, ra = return address, then jumps to the target.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_move_balc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "rri")) {
		return NULL;
	}
	if (OPCOUNT() != 3 || !IS_IMM(2)) {
		return NULL;
	}
	RzILOpEffect *link = SETG(MIPS_REG_RA, UN(gprlen, mips_link_address(insn, false)));
	RzILOpEffect *jump = JMP(MIPS_IMM(2));
	if (IS_ZERO_REG(0)) {
		return SEQ2(link, jump);
	}
	return SEQ3(SETG(REG(0), MIPS_REG(1)), link, jump);
}

/**
 * \brief Lifts the instructions of nanoMIPS which set a register to an address or a
 * constant that capstone gives as the immediate: LAPC.B, LAPC.H, LA and LI (rt, imm).
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_set_imm(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "ri")) {
		return NULL;
	}
	if (OPCOUNT() != 2 || !IS_IMM(1)) {
		return NULL;
	}
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();
	return SETG(REG(0), MIPS_IMM(1));
}

/**
 * \brief Lifts SWPC of nanoMIPS (SWPC[48]): stores rt at the address, which capstone gives
 * as the immediate.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_swpc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "ri")) {
		return NULL;
	}
	if (OPCOUNT() != 2 || !IS_IMM(1)) {
		return NULL;
	}
	return STOREW(UN(gprlen, (ut64)IMM(1)), mips_store_word(REG(0), gprlen));
}

/**
 * \brief Lifts NOT of nanoMIPS: rd = ~rs.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_not(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "rr")) {
		return NULL;
	}
	if (OPCOUNT() != 2) {
		return NULL;
	}
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();
	return SETG(REG(0), LOGNOT(MIPS_REG(1)));
}

/**
 * \brief Lifts SEQI of nanoMIPS: rt = rs == imm.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_seqi(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "rri")) {
		return NULL;
	}
	if (OPCOUNT() != 3 || !IS_IMM(2)) {
		return NULL;
	}
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();
	return SETG(REG(0), BOOL_TO_BV(EQ(MIPS_REG(1), MIPS_IMM(2)), gprlen));
}

/**
 * \brief Lifts SOV of nanoMIPS: rd = 1 when the signed addition rs + rt overflows, else 0.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_sov(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "rrr")) {
		return NULL;
	}
	if (OPCOUNT() != 3) {
		return NULL;
	}
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();
	// the sum has a sign that is not the one of both the operands
	RzILOpEffect *sum = SETL("sum", ADD(MIPS_REG(1), MIPS_REG(2)));
	RzILOpPure *rs_diff = LOGXOR(MIPS_REG(1), VARL("sum"));
	RzILOpPure *rt_diff = LOGXOR(MIPS_REG(2), VARL("sum"));
	return SEQ2(sum, SETG(REG(0), BOOL_TO_BV(MSB(LOGAND(rs_diff, rt_diff)), gprlen)));
}

/**
 * \brief The address of LWPC and LWUPC: PC + offset in MIPS R6 (the PC is not aligned, as
 * it is by LDPC), and the immediate itself in nanoMIPS (LWPC[48]), where capstone gives the
 * address (PC + 6 + offset).
 *
 * \param insn The instruction.
 * \return The address of the word.
 */
static ut64 mips_pc_word_address(RZ_NONNULL const cs_insn *insn) {
	if (insn->size == 6) {
		return (ut64)IMM(1);
	}
	return insn->address + (st64)IMM(1);
}

/**
 * \brief Lifts LWPC: rt = sign extended word at the address (see mips_pc_word_address()).
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_lwpc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Word PC-relative (signed)
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	ut64 address = mips_pc_word_address(insn);

	RzILOpPure *memaddr = UN(gprlen, address);
	RzILOpPure *res = LOADW(MIPS_WORD_SIZE, memaddr);
	if (gprlen > 32) {
		res = SIGNED(gprlen, res);
	}
	return SETG(REG(0), res);
}

static RzILOpEffect *mips_il_lwu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	RzILOpPure *res = LOADW(MIPS_WORD_SIZE, memaddr);
	if (gprlen > 32) {
		res = UNSIGNED(gprlen, res);
	}
	return SETG(rt, res);
}

/**
 * \brief Lifts LWUPC: rt = zero extended word at PC + offset (see mips_pc_word_address()).
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_lwupc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Word PC-relative (unsigned)
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	ut64 address = mips_pc_word_address(insn);

	RzILOpPure *memaddr = UN(gprlen, address);
	RzILOpPure *res = LOADW(MIPS_WORD_SIZE, memaddr);
	if (gprlen > 32) {
		res = UNSIGNED(gprlen, res);
	}
	return SETG(REG(0), res);
}

static RzILOpEffect *mips_il_lwl(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Word Left
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_ldl(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Doubleword Left
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_lwr(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Word Right
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_ldr(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Doubleword Right
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_lsa(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Scaled Address
	// LSA rd, rs, rt, sa | rd = (rs << (sa+1)) + rt
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);
	ut64 sa = IMM(3); // plus one added by capstone

	RzILOpPure *shiftl = SHIFTL0(rs, U8(sa));
	return SETG(rd, ADD(shiftl, rt));
}

static RzILOpEffect *mips_il_madd(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);

	// product is on 64 bit value so sign extend it
	RzILOpPure *rs64 = SIGNED(64, rs);
	RzILOpPure *rt64 = SIGNED(64, rt);
	RzILOpPure *prod = MUL(rs64, rt64);

	// cast hi and lo to 64 bits
	// we need to take logical or of these two to form a 64 bit value
	RzILOpPure *hi64 = CAST(64, IL_FALSE, VARG(MIPS_REG_HI));
	RzILOpPure *lo64 = CAST(64, IL_FALSE, VARG(MIPS_REG_LO));
	RzILOpPure *hi_lo = LOGOR(SHIFTL0(hi64, U8(32)), lo64);

	// add product and hi_lo concatenated value
	RzILOpEffect *res = SETL("temp", ADD(hi_lo, prod));

	// cast back to 32 bits
	RzILOpPure *res_hi = TRUNC32(SHIFTR0(VARL("temp"), U8(32)));
	RzILOpPure *res_lo = TRUNC32(VARL("temp"));

	RzILOpEffect *set_hi = SETG(MIPS_REG_HI, res_hi);
	RzILOpEffect *set_lo = SETG(MIPS_REG_LO, res_lo);

	return SEQ3(res, set_hi, set_lo);
}

static RzILOpEffect *mips_il_maddu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);

	// product is on 64 bit value so zero extend it
	RzILOpPure *rs64 = UNSIGNED(64, rs);
	RzILOpPure *rt64 = UNSIGNED(64, rt);
	RzILOpPure *prod = MUL(rs64, rt64);

	// cast hi and lo to 64 bits
	// we need to take logical or of these two to form a 64 bit value
	RzILOpPure *hi64 = CAST(64, IL_FALSE, VARG(MIPS_REG_HI));
	RzILOpPure *lo64 = CAST(64, IL_FALSE, VARG(MIPS_REG_LO));
	RzILOpPure *hi_lo = LOGOR(SHIFTL0(hi64, U8(32)), lo64);

	// add product and hi_lo concatenated value
	RzILOpEffect *res = SETL("temp", ADD(hi_lo, prod));

	// cast back to 32 bits
	RzILOpPure *res_hi = TRUNC32(SHIFTR0(VARL("temp"), U8(32)));
	RzILOpPure *res_lo = TRUNC32(VARL("temp"));

	RzILOpEffect *set_hi = SETG(MIPS_REG_HI, res_hi);
	RzILOpEffect *set_lo = SETG(MIPS_REG_LO, res_lo);

	return SEQ3(res, set_hi, set_lo);
}

static RzILOpEffect *mips_il_mfhi(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	return SETG(REG(0), VARG(MIPS_REG_HI));
}

static RzILOpEffect *mips_il_mflo(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	return SETG(REG(0), VARG(MIPS_REG_LO));
}

static RzILOpEffect *mips_il_mod(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Modulo Words Signed
	// MOD rd, rs, rt

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);
	return SETG(rd, SMOD(rs, rt));
}

static RzILOpEffect *mips_il_modu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Modulo Words Unsigned
	// MODU rd, rs, rt

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);
	return SETG(rd, MOD(rs, rt));
}

static RzILOpEffect *mips_il_movn(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	// Move Conditional on Not Zero
	if (IS_ZERO_REG(2)) {
		// rt is zero, thus always false
		return NOP();
	}

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);
	return BRANCH(IS_ZERO(rt), NOP(), SETG(rd, rs));
}

static RzILOpEffect *mips_il_movz(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Move Conditional on Zero
	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);

	if (IS_ZERO_REG(2)) {
		// rt is zero, thus always true
		return SETG(rd, rs);
	}

	RzILOpPure *rt = MIPS_REG(2);
	return BRANCH(IS_ZERO(rt), SETG(rd, rs), NOP());
}

static RzILOpEffect *mips_il_msub(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);

	// product is on 64 bit value so sign extend it
	RzILOpPure *rs64 = SIGNED(64, rs);
	RzILOpPure *rt64 = SIGNED(64, rt);
	RzILOpPure *prod = MUL(rs64, rt64);

	// cast hi and lo to 64 bits
	// we need to take logical or of these two to form a 64 bit value
	RzILOpPure *hi64 = CAST(64, IL_FALSE, VARG(MIPS_REG_HI));
	RzILOpPure *lo64 = CAST(64, IL_FALSE, VARG(MIPS_REG_LO));
	RzILOpPure *hi_lo = LOGOR(SHIFTL0(hi64, U8(32)), lo64);

	// add product and hi_lo concatenated value
	RzILOpEffect *res = SETL("temp", SUB(hi_lo, prod));

	// cast back to 32 bits
	RzILOpPure *res_hi = TRUNC32(SHIFTR0(VARL("temp"), U8(32)));
	RzILOpPure *res_lo = TRUNC32(VARL("temp"));

	RzILOpEffect *set_hi = SETG(MIPS_REG_HI, res_hi);
	RzILOpEffect *set_lo = SETG(MIPS_REG_LO, res_lo);

	return SEQ3(res, set_hi, set_lo);
}

static RzILOpEffect *mips_il_msubu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);

	// product is on 64 bit value so zero extend it
	RzILOpPure *rs64 = UNSIGNED(64, rs);
	RzILOpPure *rt64 = UNSIGNED(64, rt);
	RzILOpPure *prod = MUL(rs64, rt64);

	// cast hi and lo to 64 bits
	// we need to take logical or of these two to form a 64 bit value
	RzILOpPure *hi64 = CAST(64, IL_FALSE, VARG(MIPS_REG_HI));
	RzILOpPure *lo64 = CAST(64, IL_FALSE, VARG(MIPS_REG_LO));
	RzILOpPure *hi_lo = LOGOR(SHIFTL0(hi64, U8(32)), lo64);

	// subtract product to hi_lo concatenated value
	RzILOpEffect *res = SETL("temp", SUB(hi_lo, prod));

	// cast back to 32 bits
	RzILOpPure *res_hi = TRUNC32(SHIFTR0(VARL("temp"), U8(32)));
	RzILOpPure *res_lo = TRUNC32(VARL("temp"));

	RzILOpEffect *set_hi = SETG(MIPS_REG_HI, res_hi);
	RzILOpEffect *set_lo = SETG(MIPS_REG_LO, res_lo);

	return SEQ3(res, set_hi, set_lo);
}

static RzILOpEffect *mips_il_mthi(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	return SETG(MIPS_REG_HI, MIPS_REG(0));
}

static RzILOpEffect *mips_il_mtlo(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	return SETG(MIPS_REG_LO, MIPS_REG(0));
}

static RzILOpEffect *mips_il_mul(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		SETG(rd, MIPS_ZERO());
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	if (gprlen == 32) {
		// product is on 64 bit value so sign extend it
		rs = SIGNED(64, rs);
		rt = SIGNED(64, rt);
	}
	RzILOpPure *prod = MUL(rs, rt);

	// truncate to 32 bits (lo).
	rs = TRUNC32(prod);

	if (gprlen > 32) {
		// sign-extend to gprlen
		rs = SIGNED(gprlen, rs);
	}

	return SETG(rd, rs);
}

static RzILOpEffect *mips_il_mulu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		SETG(rd, MIPS_ZERO());
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	if (gprlen == 32) {
		// product is on 64 bit value so zero extend it
		rs = UNSIGNED(64, rs);
		rt = UNSIGNED(64, rt);
	}
	RzILOpPure *prod = MUL(rs, rt);

	// truncate to 32 bits (lo).
	rs = TRUNC32(prod);

	if (gprlen > 32) {
		// sign-extend to gprlen (even when unsigned)
		rs = SIGNED(gprlen, rs);
	}

	return SETG(rd, rs);
}

static RzILOpEffect *mips_il_dmul(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// 64bit only
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		SETG(rd, MIPS_ZERO());
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	// product is on 128 bit value so sign extend it
	rs = SIGNED(128, rs);
	rt = SIGNED(128, rt);
	RzILOpPure *prod = MUL(rs, rt);

	// truncate to 64 bits (lo).
	return SETG(rd, TRUNC64(prod));
}

static RzILOpEffect *mips_il_dmulu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// 64bit only
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		SETG(rd, MIPS_ZERO());
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	// product is on 128 bit value so zero extend it
	rs = UNSIGNED(128, rs);
	rt = UNSIGNED(128, rt);
	RzILOpPure *prod = MUL(rs, rt);

	// truncate to 64 bits (lo).
	return SETG(rd, TRUNC64(prod));
}

static RzILOpEffect *mips_il_muh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		SETG(rd, MIPS_ZERO());
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	if (gprlen == 32) {
		// product is on 64 bit value so sign extend it
		rs = SIGNED(64, rs);
		rt = SIGNED(64, rt);
	}
	RzILOpPure *prod = MUL(rs, rt);

	// shift and truncate to 32 bits (hi).
	rs = TRUNC32(SHIFTR0(prod, U8(32)));

	if (gprlen > 32) {
		// sign-extend to gprlen
		rs = SIGNED(gprlen, rs);
	}

	return SETG(rd, rs);
}

static RzILOpEffect *mips_il_dmuh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// 64bit only
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		SETG(rd, MIPS_ZERO());
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	// product is on 128 bit value so sign extend it
	rs = SIGNED(128, rs);
	rt = SIGNED(128, rt);
	RzILOpPure *prod = MUL(rs, rt);

	// shift and truncate to 64 bits (hi).
	RzILOpPure *res = TRUNC64(SHIFTR0(prod, U8(64)));
	return SETG(rd, res);
}

static RzILOpEffect *mips_il_muhu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		SETG(rd, MIPS_ZERO());
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	if (gprlen == 32) {
		// product is on 64 bit value so zero extend it
		rs = UNSIGNED(64, rs);
		rt = UNSIGNED(64, rt);
	}
	RzILOpPure *prod = MUL(rs, rt);

	// shift and truncate to 32 bits (hi).
	rs = TRUNC32(SHIFTR0(prod, U8(32)));

	if (gprlen > 32) {
		// sign-extend to gprlen (even when unsigned)
		rs = SIGNED(gprlen, rs);
	}

	return SETG(rd, rs);
}

static RzILOpEffect *mips_il_dmuhu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// 64bit only
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		SETG(rd, MIPS_ZERO());
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	// product is on 128 bit value so zero extend it
	rs = UNSIGNED(128, rs);
	rt = UNSIGNED(128, rt);
	RzILOpPure *prod = MUL(rs, rt);

	// shift and truncate to 64 bits (hi).
	RzILOpPure *res = TRUNC64(SHIFTR0(prod, U8(64)));
	return SETG(rd, res);
}

static RzILOpEffect *mips_il_mult(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (IS_ZERO_REG(0) || IS_ZERO_REG(1)) {
		// multiply by zero always returns zero.
		RzILOpEffect *set_hi = SETG(MIPS_REG_HI, MIPS_ZERO());
		RzILOpEffect *set_lo = SETG(MIPS_REG_LO, MIPS_ZERO());
		return SEQ2(set_hi, set_lo);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);

	// product is on 64 bit value so sign extend it
	RzILOpPure *rs64 = SIGNED(64, rs);
	RzILOpPure *rt64 = SIGNED(64, rt);
	RzILOpPure *prod = MUL(rs64, rt64);

	// store result in temp
	RzILOpEffect *res = SETL("temp", prod);

	// cast back to 32 bits
	RzILOpPure *res_hi = TRUNC32(SHIFTR0(VARL("temp"), U8(32)));
	RzILOpPure *res_lo = TRUNC32(VARL("temp"));

	RzILOpEffect *set_hi = SETG(MIPS_REG_HI, res_hi);
	RzILOpEffect *set_lo = SETG(MIPS_REG_LO, res_lo);

	return SEQ3(res, set_hi, set_lo);
}

static RzILOpEffect *mips_il_dmult(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// 64bit only
	if (IS_ZERO_REG(0) || IS_ZERO_REG(1)) {
		// multiply by zero always returns zero.
		RzILOpEffect *set_hi = SETG(MIPS_REG_HI, MIPS_ZERO());
		RzILOpEffect *set_lo = SETG(MIPS_REG_LO, MIPS_ZERO());
		return SEQ2(set_hi, set_lo);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);

	// product is on 128 bit value so sign extend it
	RzILOpPure *rs128 = SIGNED(128, rs);
	RzILOpPure *rt128 = SIGNED(128, rt);
	RzILOpPure *prod = MUL(rs128, rt128);

	// store result in temp
	RzILOpEffect *res = SETL("temp", prod);

	// cast back to 64 bits
	RzILOpPure *res_hi = TRUNC64(SHIFTR0(VARL("temp"), U8(64)));
	RzILOpPure *res_lo = TRUNC64(VARL("temp"));

	RzILOpEffect *set_hi = SETG(MIPS_REG_HI, res_hi);
	RzILOpEffect *set_lo = SETG(MIPS_REG_LO, res_lo);

	return SEQ3(res, set_hi, set_lo);
}

static RzILOpEffect *mips_il_multu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (IS_ZERO_REG(0) || IS_ZERO_REG(1)) {
		// multiply by zero always returns zero.
		RzILOpEffect *set_hi = SETG(MIPS_REG_HI, MIPS_ZERO());
		RzILOpEffect *set_lo = SETG(MIPS_REG_LO, MIPS_ZERO());
		return SEQ2(set_hi, set_lo);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);

	// product is on 64 bit value so zero extend it
	RzILOpPure *rs64 = UNSIGNED(64, rs);
	RzILOpPure *rt64 = UNSIGNED(64, rt);
	RzILOpPure *prod = MUL(rs64, rt64);

	// store result in temp
	RzILOpEffect *res = SETL("temp", prod);

	// cast back to 32 bits
	RzILOpPure *res_hi = TRUNC32(SHIFTR0(VARL("temp"), U8(32)));
	RzILOpPure *res_lo = TRUNC32(VARL("temp"));

	RzILOpEffect *set_hi = SETG(MIPS_REG_HI, res_hi);
	RzILOpEffect *set_lo = SETG(MIPS_REG_LO, res_lo);

	return SEQ3(res, set_hi, set_lo);
}

static RzILOpEffect *mips_il_dmultu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (IS_ZERO_REG(0) || IS_ZERO_REG(1)) {
		// multiply by zero always returns zero.
		RzILOpEffect *set_hi = SETG(MIPS_REG_HI, MIPS_ZERO());
		RzILOpEffect *set_lo = SETG(MIPS_REG_LO, MIPS_ZERO());
		return SEQ2(set_hi, set_lo);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);

	// product is on 128 bit value so zero extend it
	RzILOpPure *rs128 = UNSIGNED(128, rs);
	RzILOpPure *rt128 = UNSIGNED(128, rt);
	RzILOpPure *prod = MUL(rs128, rt128);

	// store result in temp
	RzILOpEffect *res = SETL("temp", prod);

	// cast back to 64 bits
	RzILOpPure *res_hi = TRUNC64(SHIFTR0(VARL("temp"), U8(64)));
	RzILOpPure *res_lo = TRUNC64(VARL("temp"));

	RzILOpEffect *set_hi = SETG(MIPS_REG_HI, res_hi);
	RzILOpEffect *set_lo = SETG(MIPS_REG_LO, res_lo);

	return SEQ3(res, set_hi, set_lo);
}

/**
 * \brief Lifts AND16, OR16 and XOR16 of microMIPS: rd = rd op rs.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_logic16(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "rr")) {
		return NULL;
	}
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rd = MIPS_REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *res = NULL;
	switch (insn->id) {
	case MIPS_INS_AND16:
		res = LOGAND(rd, rs);
		break;
	case MIPS_INS_OR16:
		res = LOGOR(rd, rs);
		break;
	default:
		res = LOGXOR(rd, rs);
		break;
	}
	return SETG(REG(0), res);
}

/**
 * \brief Lifts NOT16 of microMIPS: rd = ~rs.
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_not16(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "rr")) {
		return NULL;
	}
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	return SETG(REG(0), LOGNOT(MIPS_REG(1)));
}

/**
 * \brief Lifts MOVEP of microMIPS, which moves two registers at once: rd1 = rs, rd2 = rt
 * (the sources are read before the writes).
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_movep(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (!mips_operands(insn, "rrrr")) {
		return NULL;
	}
	if (OPCOUNT() < 4) {
		return NULL;
	}
	RzILOpEffect *rs = SETL("rs", MIPS_REG(2));
	RzILOpEffect *rt = SETL("rt", MIPS_REG(3));
	RzILOpEffect *rd1 = NULL;
	RzILOpEffect *rd2 = NULL;
	if (IS_ZERO_REG(0)) {
		rd1 = NOP();
	} else {
		rd1 = SETG(REG(0), VARL("rs"));
	}
	if (IS_ZERO_REG(1)) {
		rd2 = NOP();
	} else {
		rd2 = SETG(REG(1), VARL("rt"));
	}
	return SEQ4(rs, rt, rd1, rd2);
}

static RzILOpEffect *mips_il_nor(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	return SETG(rd, LOGNOT(LOGOR(rs, rt)));
}

static RzILOpEffect *mips_il_or(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	if (OPCOUNT() < 3) {
		// move
		return mips_il_move(handle, insn, gprlen);
	}

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) && IS_ZERO_REG(2)) {
		RzILOpPure *zero = SN(gprlen, 0);
		return SETG(rd, zero);
	} else if (IS_ZERO_REG(1)) {
		RzILOpPure *rt = MIPS_REG(2);
		return SETG(rd, rt);
	} else if (IS_ZERO_REG(2)) {
		RzILOpPure *rs = MIPS_REG(1);
		return SETG(rd, rs);
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	return SETG(rd, LOGOR(rs, rt));
}

static RzILOpEffect *mips_il_ori(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);

	if (IS_ZERO_REG(1)) {
		// this also covers when IMM(2) is 0
		RzILOpPure *imm = MIPS_IMM(2);
		return SETG(rd, imm);
	} else if (IMM(2) == 0) {
		RzILOpPure *rs = MIPS_REG(1);
		return SETG(rd, rs);
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *imm = MIPS_IMM(2);

	return SETG(rd, LOGOR(rs, imm));
}

static RzILOpEffect *mips_il_rotr(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Rotate Word Right
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	ut32 sa = IMM(2);
	if (!sa) {
		// is just a move.
		return mips_il_move(handle, insn, gprlen);
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *left = SHIFTL0(DUP(rt), U8(gprlen - sa));
	RzILOpPure *right = SHIFTR0(rt, U8(sa));
	RzILOpPure *rotr = LOGOR(left, right);
	return SETG(rd, rotr);
}

static RzILOpEffect *mips_il_drotr32(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Rotate Right Plus 32
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	ut32 sa = IMM(2) + 32;

	RzILOpPure *left = SHIFTL0(DUP(rt), U8(gprlen - sa));
	RzILOpPure *right = SHIFTR0(rt, U8(sa));
	RzILOpPure *rotr = LOGOR(left, right);
	return SETG(rd, rotr);
}

static RzILOpEffect *mips_il_rotrv(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Rotate Word Right Variable
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *rs = MIPS_REG(2);
	RzILOpPure *reglen = UN(gprlen, gprlen); // a number that contains its own size

	RzILOpPure *left = SHIFTL0(DUP(rt), SUB(reglen, DUP(rs)));
	RzILOpPure *right = SHIFTR0(rt, rs);
	RzILOpPure *rotr = LOGOR(left, right);
	return SETG(rd, rotr);
}

static RzILOpEffect *mips_il_sb(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *trunc = NULL;
	if (IS_ZERO_REG(0)) {
		trunc = SN(MIPS_BYTE_SIZE, 0);
	} else {
		RzILOpPure *rt = MIPS_REG(0);
		trunc = TRUNC8(rt);
	}
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	return STOREW(memaddr, trunc);
}

static RzILOpEffect *mips_il_sd(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *rt = MIPS_REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	return STOREW(memaddr, rt);
}

static RzILOpEffect *mips_il_seb(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Sign-Extend Byte
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rt = MIPS_REG(1);
	return SETG(REG(0), SIGNED(gprlen, UNSIGNED(MIPS_BYTE_SIZE, rt)));
}

static RzILOpEffect *mips_il_seh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Sign-Extend Halfword
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rt = MIPS_REG(1);
	return SETG(REG(0), SIGNED(gprlen, UNSIGNED(MIPS_HALF_SIZE, rt)));
}

static RzILOpEffect *mips_il_seleqz(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Select GPR value or zero (equal zero)
	// rd = rt == 0 ? rs : 0
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	return BRANCH(IS_ZERO(rt), SETG(REG(0), rs), SETG(REG(0), MIPS_ZERO()));
}

static RzILOpEffect *mips_il_selnez(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Select GPR value or zero (not equal zero)
	// rd = rt != 0 ? rs : 0
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	return BRANCH(IS_ZERO(rt), SETG(REG(0), MIPS_ZERO()), SETG(REG(0), rs));
}

static RzILOpEffect *mips_il_sh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *trunc = NULL;
	if (IS_ZERO_REG(0)) {
		trunc = SN(MIPS_HALF_SIZE, 0);
	} else {
		RzILOpPure *rt = MIPS_REG(0);
		trunc = TRUNC16(rt);
	}
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	return STOREW(memaddr, trunc);
}

static RzILOpEffect *mips_il_sll(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() < 3 || IS_ZERO_REG(0)) {
		return NOP();
	}

	if (!IMM(2)) {
		return mips_il_move(handle, insn, gprlen);
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *sa = MIPS_IMM(2);

	return SETG(rd, SHIFTL0(rt, sa));
}

static RzILOpEffect *mips_il_dsll32(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	//  Doubleword Shift Left Logical Plus 32
	if (OPCOUNT() < 3 || IS_ZERO_REG(0)) {
		return NOP();
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *sa = UN(gprlen, IMM(2) + 32);

	return SETG(rd, SHIFTL0(rt, sa));
}

static RzILOpEffect *mips_il_sllv(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() < 3 || IS_ZERO_REG(0)) {
		return NOP();
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *rs = MIPS_REG(2);

	return SETG(rd, SHIFTL0(rt, rs));
}

/**
 * \brief Lifts SLT: rd = rs < rt (signed).
 *
 * \param handle The capstone handle.
 * \param insn The instruction.
 * \param gprlen The size of the general purpose registers.
 * \return The IL of the instruction.
 */
static RzILOpEffect *mips_il_slt(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	RzILOpPure *ult = SLT(rs, rt);
	return SETG(rd, BOOL_TO_BV(ult, gprlen));
}

static RzILOpEffect *mips_il_slti(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *imm = MIPS_IMM(2);

	RzILOpPure *ult = SLT(rs, imm);
	return SETG(rd, BOOL_TO_BV(ult, gprlen));
}

static RzILOpEffect *mips_il_sltiu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *imm = MIPS_IMM(2);

	RzILOpPure *ult = ULT(rs, imm);
	return SETG(rd, BOOL_TO_BV(ult, gprlen));
}

static RzILOpEffect *mips_il_sltu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	RzILOpPure *ult = ULT(rs, rt);
	return SETG(rd, BOOL_TO_BV(ult, gprlen));
}

static RzILOpEffect *mips_il_sra(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	if (!IMM(2)) {
		// is a move
		return mips_il_move(handle, insn, gprlen);
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *sa = MIPS_IMM(2);

	return SETG(rd, SHIFTRA(rt, sa));
}

static RzILOpEffect *mips_il_dsra32(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Shift Right Arithmetic Plus 32
	if (OPCOUNT() < 3 || IS_ZERO_REG(0)) {
		return NOP();
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *sa = UN(gprlen, IMM(2) + 32);

	return SETG(rd, SHIFTRA(rt, sa));
}

static RzILOpEffect *mips_il_srav(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *sa = MIPS_REG(2);

	return SETG(rd, SHIFTRA(rt, sa));
}

static RzILOpEffect *mips_il_srl(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	if (!IMM(2)) {
		// is a move
		return mips_il_move(handle, insn, gprlen);
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *sa = MIPS_IMM(2);

	return SETG(rd, SHIFTR0(rt, sa));
}

static RzILOpEffect *mips_il_dsrl32(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Shift Right Logical Plus 32
	if (OPCOUNT() < 3 || IS_ZERO_REG(0)) {
		return NOP();
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *sa = UN(gprlen, IMM(2) + 32);

	return SETG(rd, SHIFTR0(rt, sa));
}

static RzILOpEffect *mips_il_srlv(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *sa = MIPS_REG(2);

	return SETG(rd, SHIFTR0(rt, sa));
}

static RzILOpEffect *mips_il_sub(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	return SETG(rd, SUB(rs, rt));
}

static RzILOpEffect *mips_il_negu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *zero = MIPS_ZERO();
	RzILOpPure *rt = MIPS_REG(1);

	return SETG(rd, SUB(zero, rt));
}

static RzILOpEffect *mips_il_subu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	if (OPCOUNT() < 3) {
		// negu
		return mips_il_negu(handle, insn, gprlen);
	}

	// TODO: handle unsigness.
	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	return SETG(rd, SUB(rs, rt));
}

static RzILOpEffect *mips_il_sw(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *rt = NULL;
	if (IS_ZERO_REG(0)) {
		rt = SN(MIPS_WORD_SIZE, 0);
	} else {
		rt = MIPS_REG(0);
		if (gprlen > 32) {
			rt = TRUNC32(rt);
		}
	}

	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	return STOREW(memaddr, rt);
}

static RzILOpEffect *mips_il_swl(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Store Word Left
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_sdl(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Store Doubleword Left
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_swr(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Store Word Right
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_sdr(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Store Doubleword Right
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_wsbh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Word Swap Bytes Within Halfwords
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_dsbh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Swap Bytes Within Halfwords
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_dshd(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Swap Halfwords Within Doublewords
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_xor(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	return SETG(rd, LOGXOR(rs, rt));
}

static RzILOpEffect *mips_il_xori(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *imm = MIPS_IMM(2);

	return SETG(rd, LOGXOR(rs, imm));
}
