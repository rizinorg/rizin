// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "xap2.h"

#define XAP2_WORDS_MAX (XAP2_INSN_MAX_SIZE / XAP2_WORD_SIZE)

#define XAP2_WORD_OPERAND(w) ((ut8)((w) >> 8))
#define XAP2_WORD_OPCODE(w)  (((w) >> 4) & 0xf)
#define XAP2_WORD_REG(w)     (((w) >> 2) & 0x3)
#define XAP2_WORD_MODE(w)    ((w) & 0x3)
#define XAP2_WORD_SPECIAL(w) ((w) & 0xf) ///< selector of the opcode 0 instructions

#define XAP2_WORD_NOP      0x0000
#define XAP2_WORD_UNSIGNED 0x0009
#define XAP2_WORD_RTS      0x00e2 ///< `bra 0, X`
#define XAP2_PREFIX_MASK   0x00ff ///< bits that are zero in a prefix word

#define XAP2_OPCODE_SPECIAL 0x0
#define XAP2_OPCODE_ST_BCC  0x2 ///< st, or bgt/bge/ble/bcz with the immediate mode
#define XAP2_OPCODE_MUL     0x9
#define XAP2_OPCODE_SHIFT   0xa
#define XAP2_OPCODE_BRA     0xe
#define XAP2_OPCODE_BNE     0xf

#define XAP2_MODE_IMMEDIATE 0 ///< data: #imm, branch: pc relative
#define XAP2_MODE_DIRECT    1 ///< @address
#define XAP2_MODE_X         2 ///< data: @(offset, X), branch: offset, X
#define XAP2_MODE_Y         3 ///< @(offset, Y)

#define XAP2_SPECIAL_BRK     0x4
#define XAP2_SPECIAL_SLEEP   0x8
#define XAP2_SPECIAL_MISC    0x9 ///< unsigned, print, bc, bc2, brxl
#define XAP2_SPECIAL_ENTER   0xb
#define XAP2_SPECIAL_SIF     0xc
#define XAP2_SPECIAL_RTI     0xd
#define XAP2_SPECIAL_LEAVE   0xf
#define XAP2_MISC_PRINT_X    0xa0 ///< print X, #n with n in the low nibble
#define XAP2_MISC_PRINT_Y    0xb0 ///< print Y, #n with n in the low nibble
#define XAP2_MISC_PRINT_MASK 0xf0
#define XAP2_MISC_UNSIGNED   0x00 ///< operand of the `unsigned` word
#define XAP2_MISC_BC2        0xfd
#define XAP2_MISC_BRXL       0xfe
#define XAP2_MISC_BC         0xff

#define XAP2_CODE_ADDR_MASK 0xffffff ///< code word addresses have 24 bits
#define XAP2_CODE_SIGN      0x800000
#define XAP2_DATA_MASK      0xffff ///< data words and addresses have 16 bits
#define XAP2_DATA_SIGN      0x8000
#define XAP2_PREFIX_SCALE   0x100 ///< every prefix adds 8 bits above the operand

/**
 * \brief Sign extends an 8-bit operand.
 */
static inline st32 xap2_sext8(ut8 value) {
	return (st32)(value ^ 0x80) - 0x80;
}

/**
 * \brief Sign extends a 16-bit data value.
 */
static inline st32 xap2_sext16(st32 value) {
	return (st32)((value & XAP2_DATA_MASK) ^ XAP2_DATA_SIGN) - XAP2_DATA_SIGN;
}

/**
 * \brief Sign extends a 24-bit code offset.
 */
static inline st32 xap2_sext24(st32 value) {
	return (st32)((value & XAP2_CODE_ADDR_MASK) ^ XAP2_CODE_SIGN) - XAP2_CODE_SIGN;
}

/**
 * \brief Tells whether \p word is a prefix word.
 *
 * 0x0000 is both `nop` and a prefix of value 0: the CSR assembler emits it
 * to move a branch by one word, or for operands like 0x10005.
 */
static bool xap2_is_prefix_word(ut16 word) {
	return !(word & XAP2_PREFIX_MASK);
}

/**
 * \brief Sets the operand of an instruction that accesses data memory.
 */
static void xap2_set_data_operand(RZ_NONNULL Xap2Insn *insn, ut16 word, st32 arg) {
	switch (XAP2_WORD_MODE(word)) {
	case XAP2_MODE_IMMEDIATE:
		insn->mode = XAP2_OPERAND_IMMEDIATE;
		insn->value = xap2_sext16(arg);
		break;
	case XAP2_MODE_DIRECT:
		insn->mode = XAP2_OPERAND_DIRECT;
		insn->value = arg & XAP2_DATA_MASK;
		break;
	case XAP2_MODE_X:
		insn->mode = XAP2_OPERAND_INDEXED;
		insn->index = XAP2_REG_X;
		insn->value = xap2_sext16(arg);
		break;
	default:
		insn->mode = XAP2_OPERAND_INDEXED;
		insn->index = XAP2_REG_Y;
		insn->value = xap2_sext16(arg);
		break;
	}
}

/**
 * \brief Sets the operand of a branch.
 *
 * Relative targets count words from the instruction word itself, not from its
 * first prefix. `@address` and `@(offset, Y)` jump to the code address stored
 * in data memory (the compiler returns with `bra @(-2, Y)`), `offset, X` jumps
 * to X + offset (the return address of `bsr` is in X).
 */
static void xap2_set_branch_operand(RZ_NONNULL Xap2Insn *insn, ut16 word, st32 arg, ut64 word_addr) {
	switch (XAP2_WORD_MODE(word)) {
	case XAP2_MODE_IMMEDIATE: {
		ut64 target = ((word_addr / XAP2_WORD_SIZE) + (ut64)(st64)arg) & XAP2_CODE_ADDR_MASK;
		insn->mode = XAP2_OPERAND_RELATIVE;
		insn->value = arg;
		insn->target = target * XAP2_WORD_SIZE;
		break;
	}
	case XAP2_MODE_DIRECT:
		insn->mode = XAP2_OPERAND_DIRECT;
		insn->value = arg & XAP2_DATA_MASK;
		break;
	case XAP2_MODE_X:
		insn->mode = XAP2_OPERAND_X_RELATIVE;
		insn->value = xap2_sext24(arg);
		break;
	default:
		insn->mode = XAP2_OPERAND_INDEXED;
		insn->index = XAP2_REG_Y;
		insn->value = xap2_sext16(arg);
		break;
	}
}

/**
 * \brief Decodes the word 0x??09 (unsigned, print, bc, bc2, brxl, trap).
 *
 * The other operands are the firmware calls of the BlueLab VM: the VM runs
 * them as `trap #n` and continues with the next instruction. The CSR
 * toolchain emits them as `DC ((256*n)+9)`, i.e. in the stubs of the trap
 * functions (`$_malloc: DC ((256*3)+9)` then `rts`).
 */
static bool xap2_decode_misc(RZ_NONNULL Xap2Insn *insn, ut8 operand) {
	switch (operand) {
	case XAP2_MISC_BC2:
		insn->opcode = XAP2_OP_BC2;
		return true;
	case XAP2_MISC_BRXL:
		insn->opcode = XAP2_OP_BRXL;
		return true;
	case XAP2_MISC_BC:
		insn->opcode = XAP2_OP_BC;
		return true;
	default:
		break;
	}
	switch (operand & XAP2_MISC_PRINT_MASK) {
	case XAP2_MISC_PRINT_X:
	case XAP2_MISC_PRINT_Y:
		insn->opcode = XAP2_OP_PRINT;
		insn->reg = (operand & XAP2_MISC_PRINT_MASK) == XAP2_MISC_PRINT_X ? XAP2_REG_X : XAP2_REG_Y;
		insn->mode = XAP2_OPERAND_IMMEDIATE;
		insn->value = operand & ~XAP2_MISC_PRINT_MASK;
		return true;
	default:
		break;
	}
	if (operand == XAP2_MISC_UNSIGNED) {
		// 0x0009 is `unsigned`, which is never the last word of an instruction
		return false;
	}
	insn->opcode = XAP2_OP_TRAP;
	insn->mode = XAP2_OPERAND_IMMEDIATE;
	insn->value = operand;
	return true;
}

/// register of st/ld FLAGS, UX, UY, XH, indexed by the low nibble of the word
static const Xap2Register xap2_special_ldst_registers[] = {
	[0x1] = XAP2_REG_FLAGS,
	[0x2] = XAP2_REG_UX,
	[0x3] = XAP2_REG_UY,
	[0x5] = XAP2_REG_FLAGS,
	[0x6] = XAP2_REG_UX,
	[0x7] = XAP2_REG_UY,
	[0xa] = XAP2_REG_XH,
	[0xe] = XAP2_REG_XH,
};

/**
 * \brief Decodes the instructions with opcode 0.
 */
static bool xap2_decode_special(RZ_NONNULL Xap2Insn *insn, ut16 word, st32 arg, ut8 n_prefixes) {
	ut8 special = XAP2_WORD_SPECIAL(word);
	ut8 operand = XAP2_WORD_OPERAND(word);
	switch (special) {
	case 0x1:
	case 0x2:
	case 0x3:
	case 0xa:
	case 0x5:
	case 0x6:
	case 0x7:
	case 0xe:
		// st/ld FLAGS, UX, UY, XH: bit 2 selects ld
		insn->opcode = (special & 0x4) ? XAP2_OP_LD : XAP2_OP_ST;
		insn->reg = xap2_special_ldst_registers[special];
		insn->mode = XAP2_OPERAND_INDEXED;
		insn->index = XAP2_REG_Y;
		insn->value = xap2_sext16(arg);
		return true;
	case XAP2_SPECIAL_ENTER:
	case XAP2_SPECIAL_LEAVE: {
		// enterl/leavel #n are encoded as enter/leave #-n
		ut32 frame = arg & XAP2_DATA_MASK;
		bool is_long = frame & XAP2_DATA_SIGN;
		if (special == XAP2_SPECIAL_ENTER) {
			insn->opcode = is_long ? XAP2_OP_ENTERL : XAP2_OP_ENTER;
		} else {
			insn->opcode = is_long ? XAP2_OP_LEAVEL : XAP2_OP_LEAVE;
		}
		insn->mode = XAP2_OPERAND_IMMEDIATE;
		insn->value = is_long ? (st32)(XAP2_DATA_MASK + 1 - frame) : (st32)frame;
		return true;
	}
	default:
		break;
	}

	// the remaining ones take no operand
	if (n_prefixes > 0) {
		return false;
	}
	if (special == XAP2_SPECIAL_MISC) {
		return xap2_decode_misc(insn, operand);
	}
	if (operand) {
		return false;
	}
	switch (special) {
	case 0x0:
		insn->opcode = XAP2_OP_NOP;
		return true;
	case XAP2_SPECIAL_BRK:
		insn->opcode = XAP2_OP_BRK;
		return true;
	case XAP2_SPECIAL_SLEEP:
		insn->opcode = XAP2_OP_SLEEP;
		return true;
	case XAP2_SPECIAL_SIF:
		insn->opcode = XAP2_OP_SIF;
		return true;
	case XAP2_SPECIAL_RTI:
		insn->opcode = XAP2_OP_RTI;
		return true;
	default:
		return false;
	}
}

/// two operand instructions, indexed by the opcode field
static const Xap2Opcode xap2_alu_opcodes[] = {
	[0x1] = XAP2_OP_LD,
	[0x2] = XAP2_OP_ST,
	[0x3] = XAP2_OP_ADD,
	[0x4] = XAP2_OP_ADDC,
	[0x5] = XAP2_OP_SUB,
	[0x6] = XAP2_OP_SUBC,
	[0x7] = XAP2_OP_NADD,
	[0x8] = XAP2_OP_CMP,
	[0xb] = XAP2_OP_OR,
	[0xc] = XAP2_OP_AND,
	[0xd] = XAP2_OP_XOR,
};
/// registers of the 2-bit register field
static const Xap2Register xap2_alu_registers[] = { XAP2_REG_AH, XAP2_REG_AL, XAP2_REG_X, XAP2_REG_Y };
/// branches of opcode 2 with the immediate mode, indexed by the register field
static const Xap2Opcode xap2_bgt_opcodes[] = { XAP2_OP_BGT, XAP2_OP_BGE, XAP2_OP_BLE, XAP2_OP_BCZ };
/// branches of opcode 0xe, indexed by the register field
static const Xap2Opcode xap2_bra_opcodes[] = { XAP2_OP_BRA, XAP2_OP_BLT, XAP2_OP_BPL, XAP2_OP_BMI };
/// branches of opcode 0xf, indexed by the register field
static const Xap2Opcode xap2_bne_opcodes[] = { XAP2_OP_BNE, XAP2_OP_BEQ, XAP2_OP_BCC, XAP2_OP_BCS };

/**
 * \brief Decodes the instruction word \p word.
 *
 * \param insn       The instruction to fill
 * \param word       The instruction word
 * \param ext        The value of the prefixes before it
 * \param n_prefixes The number of prefixes before it
 * \param is_unsigned Whether the `unsigned` word precedes it
 * \param word_addr  The byte address of \p word
 * \return false when \p word is not valid with these prefixes
 */
static bool xap2_decode_word(RZ_NONNULL Xap2Insn *insn, ut16 word, st32 ext, ut8 n_prefixes, bool is_unsigned, ut64 word_addr) {
	st32 arg = ext * XAP2_PREFIX_SCALE + xap2_sext8(XAP2_WORD_OPERAND(word));
	ut8 reg = XAP2_WORD_REG(word);
	switch (XAP2_WORD_OPCODE(word)) {
	case XAP2_OPCODE_SPECIAL:
		return xap2_decode_special(insn, word, arg, n_prefixes);
	case XAP2_OPCODE_ST_BCC:
		if (XAP2_WORD_MODE(word) == XAP2_MODE_IMMEDIATE) {
			insn->opcode = xap2_bgt_opcodes[reg];
			xap2_set_branch_operand(insn, word, arg, word_addr);
			return true;
		}
		insn->opcode = XAP2_OP_ST;
		insn->reg = xap2_alu_registers[reg];
		xap2_set_data_operand(insn, word, arg);
		return true;
	case XAP2_OPCODE_MUL:
		switch (reg) {
		case 0:
			insn->opcode = is_unsigned ? XAP2_OP_UMULT : XAP2_OP_SMULT;
			break;
		case 1:
			insn->opcode = is_unsigned ? XAP2_OP_UDIV : XAP2_OP_SDIV;
			break;
		case 2:
			insn->opcode = XAP2_OP_TST;
			break;
		default:
			insn->opcode = XAP2_OP_BSR;
			xap2_set_branch_operand(insn, word, arg, word_addr);
			return true;
		}
		xap2_set_data_operand(insn, word, arg);
		return true;
	case XAP2_OPCODE_SHIFT:
		switch (reg) {
		case 0:
			insn->opcode = XAP2_OP_ASL;
			break;
		case 1:
			insn->opcode = is_unsigned ? XAP2_OP_LSR : XAP2_OP_ASR;
			break;
		case 2:
			insn->opcode = XAP2_OP_ROL;
			break;
		default:
			insn->opcode = XAP2_OP_ROR;
			break;
		}
		xap2_set_data_operand(insn, word, arg);
		return true;
	case XAP2_OPCODE_BRA:
		if (word == XAP2_WORD_RTS && !n_prefixes) {
			insn->opcode = XAP2_OP_RTS;
			return true;
		}
		insn->opcode = xap2_bra_opcodes[reg];
		xap2_set_branch_operand(insn, word, arg, word_addr);
		return true;
	case XAP2_OPCODE_BNE:
		insn->opcode = xap2_bne_opcodes[reg];
		xap2_set_branch_operand(insn, word, arg, word_addr);
		return true;
	default:
		insn->opcode = xap2_alu_opcodes[XAP2_WORD_OPCODE(word)];
		insn->reg = xap2_alu_registers[reg];
		xap2_set_data_operand(insn, word, arg);
		return true;
	}
}

/**
 * \brief Tells whether the `unsigned` word changes \p opcode.
 */
static bool xap2_uses_unsigned(Xap2Opcode opcode) {
	switch (opcode) {
	case XAP2_OP_UMULT:
	case XAP2_OP_UDIV:
	case XAP2_OP_LSR:
		return true;
	default:
		return false;
	}
}

/**
 * \brief Decodes `unsigned`, the prefixes and the instruction word they belong to.
 *
 * \return false when the words do not form one instruction: the sequence is
 *         truncated, has too many prefixes, or modifies an instruction that
 *         takes no prefix or no `unsigned`.
 */
static bool xap2_decode_sequence(RZ_NONNULL Xap2Insn *insn, RZ_NONNULL const ut16 *words, size_t n_words, ut64 addr) {
	size_t pos = 0;
	bool is_unsigned = false;
	if (words[0] == XAP2_WORD_UNSIGNED) {
		is_unsigned = true;
		pos++;
	}

	st32 ext = 0;
	ut8 n_prefixes = 0;
	for (; pos < n_words && xap2_is_prefix_word(words[pos]); pos++) {
		if (n_prefixes == XAP2_MAX_PREFIXES) {
			return false;
		}
		ext = ext * XAP2_PREFIX_SCALE + xap2_sext8(XAP2_WORD_OPERAND(words[pos]));
		n_prefixes++;
	}
	if (pos >= n_words) {
		return false;
	}

	ut64 word_addr = addr + pos * XAP2_WORD_SIZE;
	if (!xap2_decode_word(insn, words[pos], ext, n_prefixes, is_unsigned, word_addr)) {
		return false;
	}
	if (n_prefixes && !ext) {
		// only zero prefixes: they must not change the instruction (0x0000 0x00e2 is nop, rts)
		Xap2Insn plain = { 0 };
		if (!xap2_decode_word(&plain, words[pos], 0, 0, is_unsigned, word_addr) || plain.opcode != insn->opcode) {
			return false;
		}
	}
	if (is_unsigned && !xap2_uses_unsigned(insn->opcode)) {
		return false;
	}
	insn->n_prefixes = n_prefixes;
	insn->is_unsigned = is_unsigned;
	insn->size = (pos + 1) * XAP2_WORD_SIZE;
	return true;
}

/**
 * \brief Decodes \p word alone, when it does not form an instruction with the next words.
 */
static void xap2_decode_single(RZ_NONNULL Xap2Insn *insn, ut16 word, ut64 addr) {
	memset(insn, 0, sizeof(*insn));
	insn->size = XAP2_WORD_SIZE;
	if (word == XAP2_WORD_UNSIGNED) {
		insn->opcode = XAP2_OP_UNSIGNED;
		return;
	}
	if (word != XAP2_WORD_NOP && xap2_is_prefix_word(word)) {
		insn->opcode = XAP2_OP_PREFIX;
		insn->value = XAP2_WORD_OPERAND(word);
		return;
	}
	if (!xap2_decode_word(insn, word, 0, 0, false, addr)) {
		memset(insn, 0, sizeof(*insn));
		insn->opcode = XAP2_OP_INVALID;
		insn->size = XAP2_WORD_SIZE;
	}
}

/**
 * \brief Decodes the XAP2 instruction at \p buf.
 *
 * The `unsigned` word and up to two prefixes are joined with the instruction
 * they modify. When they do not form an instruction with the next words, only
 * the first word is decoded, as XAP2_OP_UNSIGNED, XAP2_OP_PREFIX or XAP2_OP_INVALID.
 *
 * \param insn The decoded instruction
 * \param buf  The bytes to decode
 * \param len  The size of \p buf
 * \param addr The byte address of \p buf
 * \return false when \p buf holds less than one word, true otherwise
 */
RZ_IPI bool xap2_decode(RZ_NONNULL RZ_OUT Xap2Insn *insn, RZ_NONNULL RZ_BORROW const ut8 *buf, size_t len, ut64 addr) {
	rz_return_val_if_fail(insn && buf, false);
	size_t n_words = RZ_MIN(len / XAP2_WORD_SIZE, XAP2_WORDS_MAX);
	if (!n_words) {
		return false;
	}
	ut16 words[XAP2_WORDS_MAX] = { 0 };
	for (size_t i = 0; i < n_words; i++) {
		words[i] = rz_read_le16(buf + i * XAP2_WORD_SIZE);
	}

	memset(insn, 0, sizeof(*insn));
	if (!xap2_decode_sequence(insn, words, n_words, addr)) {
		xap2_decode_single(insn, words[0], addr);
	}
	return true;
}

/**
 * \brief Returns the name of \p reg, NULL for XAP2_REG_NONE.
 */
RZ_IPI const char *xap2_register_name(Xap2Register reg) {
	switch (reg) {
	case XAP2_REG_AH: return "AH";
	case XAP2_REG_AL: return "AL";
	case XAP2_REG_X: return "X";
	case XAP2_REG_Y: return "Y";
	case XAP2_REG_XH: return "XH";
	case XAP2_REG_FLAGS: return "FLAGS";
	case XAP2_REG_UX: return "UX";
	case XAP2_REG_UY: return "UY";
	default: return NULL;
	}
}

static const char *xap2_opcode_mnemonics[XAP2_OP_COUNT] = {
	[XAP2_OP_INVALID] = "invalid",
	[XAP2_OP_NOP] = "nop",
	[XAP2_OP_PREFIX] = "prefix",
	[XAP2_OP_UNSIGNED] = "unsigned",
	[XAP2_OP_BRK] = "brk",
	[XAP2_OP_SLEEP] = "sleep",
	[XAP2_OP_SIF] = "sif",
	[XAP2_OP_RTI] = "rti",
	[XAP2_OP_RTS] = "rts",
	[XAP2_OP_BRXL] = "brxl",
	[XAP2_OP_BC] = "bc",
	[XAP2_OP_BC2] = "bc2",
	[XAP2_OP_PRINT] = "print",
	[XAP2_OP_TRAP] = "trap",
	[XAP2_OP_ENTER] = "enter",
	[XAP2_OP_ENTERL] = "enterl",
	[XAP2_OP_LEAVE] = "leave",
	[XAP2_OP_LEAVEL] = "leavel",
	[XAP2_OP_LD] = "ld",
	[XAP2_OP_ST] = "st",
	[XAP2_OP_ADD] = "add",
	[XAP2_OP_ADDC] = "addc",
	[XAP2_OP_SUB] = "sub",
	[XAP2_OP_SUBC] = "subc",
	[XAP2_OP_NADD] = "nadd",
	[XAP2_OP_CMP] = "cmp",
	[XAP2_OP_OR] = "or",
	[XAP2_OP_AND] = "and",
	[XAP2_OP_XOR] = "xor",
	[XAP2_OP_SMULT] = "smult",
	[XAP2_OP_UMULT] = "umult",
	[XAP2_OP_SDIV] = "sdiv",
	[XAP2_OP_UDIV] = "udiv",
	[XAP2_OP_TST] = "tst",
	[XAP2_OP_ASL] = "asl",
	[XAP2_OP_ASR] = "asr",
	[XAP2_OP_LSR] = "lsr",
	[XAP2_OP_ROL] = "rol",
	[XAP2_OP_ROR] = "ror",
	[XAP2_OP_BRA] = "bra",
	[XAP2_OP_BLT] = "blt",
	[XAP2_OP_BPL] = "bpl",
	[XAP2_OP_BMI] = "bmi",
	[XAP2_OP_BNE] = "bne",
	[XAP2_OP_BEQ] = "beq",
	[XAP2_OP_BCC] = "bcc",
	[XAP2_OP_BCS] = "bcs",
	[XAP2_OP_BGT] = "bgt",
	[XAP2_OP_BGE] = "bge",
	[XAP2_OP_BLE] = "ble",
	[XAP2_OP_BCZ] = "bcz",
	[XAP2_OP_BSR] = "bsr",
};

/**
 * \brief Returns the mnemonic of \p opcode, "invalid" for an unknown one.
 */
RZ_IPI const char *xap2_mnemonic(Xap2Opcode opcode) {
	if ((size_t)opcode >= RZ_ARRAY_SIZE(xap2_opcode_mnemonics) || !xap2_opcode_mnemonics[opcode]) {
		return "invalid";
	}
	return xap2_opcode_mnemonics[opcode];
}

/**
 * \brief Appends \p value as hex, with a minus sign when it is negative.
 */
static void xap2_append_signed(RZ_NONNULL RzStrBuf *sb, st32 value) {
	if (value < 0) {
		rz_strbuf_appendf(sb, "-0x%04" PFMT32x, (ut32) - (st64)value);
	} else {
		rz_strbuf_appendf(sb, "0x%04" PFMT32x, (ut32)value);
	}
}

/**
 * \brief Tells whether the immediate of \p opcode is printed unsigned.
 */
static bool xap2_immediate_is_unsigned(Xap2Opcode opcode) {
	switch (opcode) {
	case XAP2_OP_OR:
	case XAP2_OP_AND:
	case XAP2_OP_XOR:
	case XAP2_OP_ENTER:
	case XAP2_OP_ENTERL:
	case XAP2_OP_LEAVE:
	case XAP2_OP_LEAVEL:
	case XAP2_OP_PRINT:
	case XAP2_OP_TRAP:
		return true;
	default:
		return false;
	}
}

/**
 * \brief Prints \p insn in the syntax of the CSR assembler.
 *
 * Relative branch targets are printed as byte addresses, Y offsets
 * (stack frame offsets) and arithmetic immediates as signed values.
 *
 * \param insn The decoded instruction
 * \param sb   The buffer to write to, which is overwritten
 * \return false when \p insn is XAP2_OP_INVALID
 */
RZ_IPI bool xap2_insn_to_string(RZ_NONNULL const Xap2Insn *insn, RZ_NONNULL RZ_OUT RzStrBuf *sb) {
	rz_return_val_if_fail(insn && sb, false);
	rz_strbuf_set(sb, xap2_mnemonic(insn->opcode));
	switch (insn->opcode) {
	case XAP2_OP_INVALID:
		return false;
	case XAP2_OP_PREFIX:
		rz_strbuf_appendf(sb, " 0x%02" PFMT32x, (ut32)insn->value);
		return true;
	default:
		break;
	}

	const char *reg = xap2_register_name(insn->reg);
	if (reg) {
		rz_strbuf_appendf(sb, " %s", reg);
	}
	if (insn->mode == XAP2_OPERAND_NONE) {
		return true;
	}
	rz_strbuf_append(sb, reg ? ", " : " ");

	switch (insn->mode) {
	case XAP2_OPERAND_IMMEDIATE:
		rz_strbuf_append(sb, "#");
		if (xap2_immediate_is_unsigned(insn->opcode)) {
			rz_strbuf_appendf(sb, "0x%04" PFMT32x, (ut32)insn->value & XAP2_DATA_MASK);
		} else {
			xap2_append_signed(sb, insn->value);
		}
		break;
	case XAP2_OPERAND_DIRECT:
		rz_strbuf_appendf(sb, "@0x%04" PFMT32x, (ut32)insn->value);
		break;
	case XAP2_OPERAND_INDEXED:
		rz_strbuf_append(sb, "@(");
		if (insn->index == XAP2_REG_Y) {
			xap2_append_signed(sb, insn->value);
		} else {
			rz_strbuf_appendf(sb, "0x%04" PFMT32x, (ut32)insn->value & XAP2_DATA_MASK);
		}
		rz_strbuf_appendf(sb, ", %s)", xap2_register_name(insn->index));
		break;
	case XAP2_OPERAND_RELATIVE:
		rz_strbuf_appendf(sb, "0x%" PFMT64x, insn->target);
		break;
	case XAP2_OPERAND_X_RELATIVE:
		xap2_append_signed(sb, insn->value);
		rz_strbuf_append(sb, ", X");
		break;
	default:
		rz_warn_if_reached();
		break;
	}
	return true;
}
