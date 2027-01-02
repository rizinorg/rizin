// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file xap2_asm.c
 * Assembler of the Cambridge Consultants XAP2 (CSR BlueCore) instruction set.
 *
 * It reads the syntax printed by xap2_insn_to_string() and the numbers of the
 * CSR assembler (H'1F). Operands are encoded with the fewest prefix words.
 */

#include <rz_util.h>
#include "xap2.h"

#define XAP2_ASM_MAX_OPERANDS 2
#define XAP2_ASM_LSL          "lsl" ///< alias of asl

#define XAP2_ENC_WORD_NOP      0x0000
#define XAP2_ENC_WORD_BRK      0x0004
#define XAP2_ENC_WORD_SLEEP    0x0008
#define XAP2_ENC_WORD_UNSIGNED 0x0009
#define XAP2_ENC_WORD_SIF      0x000c
#define XAP2_ENC_WORD_RTI      0x000d
#define XAP2_ENC_WORD_RTS      0x00e2
#define XAP2_ENC_WORD_BC2      0xfd09
#define XAP2_ENC_WORD_BRXL     0xfe09
#define XAP2_ENC_WORD_BC       0xff09
#define XAP2_ENC_PRINT_X       0xa009
#define XAP2_ENC_PRINT_Y       0xb009
#define XAP2_ENC_PRINT_MAX     0xf
#define XAP2_ENC_TRAP          0x0009 ///< `trap #n` is 0xnn09
#define XAP2_ENC_ENTER         0x0b
#define XAP2_ENC_LEAVE         0x0f
#define XAP2_ENC_SPECIAL_LD    0x4 ///< added to the st FLAGS/UX/UY/XH selector

#define XAP2_ENC_MODE_IMMEDIATE 0
#define XAP2_ENC_MODE_DIRECT    1
#define XAP2_ENC_MODE_X         2
#define XAP2_ENC_MODE_Y         3

#define XAP2_ENC_DATA_BITS 16 ///< data operands are signed 16-bit values
#define XAP2_ENC_CODE_BITS 24 ///< code word addresses and offsets have 24 bits and wrap
#define XAP2_ENC_DATA_MIN  (-0x8000)
#define XAP2_ENC_DATA_MAX  0xffff
#define XAP2_ENC_CODE_MIN  (-0x800000)
#define XAP2_ENC_CODE_MAX  0x7fffff
#define XAP2_ENC_FRAME_MAX 0x7fff ///< largest frame of enter/leave, larger ones are enterl/leavel

typedef enum {
	XAP2_ASM_OPERAND_REG,
	XAP2_ASM_OPERAND_IMMEDIATE,
	XAP2_ASM_OPERAND_DIRECT,
	XAP2_ASM_OPERAND_INDEXED,
	XAP2_ASM_OPERAND_NUMBER,
} Xap2AsmOperandKind;

typedef struct {
	Xap2AsmOperandKind kind;
	Xap2Register reg; ///< register, or index register of XAP2_ASM_OPERAND_INDEXED
	st64 value;
} Xap2AsmOperand;

/**
 * \brief Sign extends an 8-bit value.
 */
static inline st64 xap2_enc_sext8(st64 value) {
	return (st64)((value & 0xff) ^ 0x80) - 0x80;
}

/**
 * \brief Sign extends the low \p bits bits of \p value.
 */
static inline st64 xap2_enc_sext(st64 value, ut32 bits) {
	st64 sign = (st64)1 << (bits - 1);
	st64 mask = ((st64)1 << bits) - 1;
	return ((value & mask) ^ sign) - sign;
}

/**
 * \brief Splits \p value into \p n_bytes sign extended bytes, the operand byte first.
 *
 * The decoder adds the sign extended bytes, so \p value fits when it is such
 * a sum. Like the CSR assembler, values are encoded exactly, without relying
 * on the 16-bit wrap around of data operands. The last byte (the first prefix)
 * is zero only when \p allow_zero_prefix is set: the word 0x0000 is also `nop`.
 *
 * \return false when \p value does not fit.
 */
static bool xap2_enc_split(st64 value, ut8 n_bytes, bool allow_zero_prefix, RZ_NONNULL RZ_OUT ut8 *bytes) {
	st64 max = 0;
	st64 min = 0;
	for (ut8 i = 0; i < n_bytes; i++) {
		max = max * 0x100 + 0x7f;
		min = min * 0x100 - 0x80;
	}
	if (value < min || value > max) {
		return false;
	}
	st64 v = value;
	for (ut8 i = 0; i < n_bytes; i++) {
		st64 byte = xap2_enc_sext8(v);
		bytes[i] = (ut8)(byte & 0xff);
		v = (v - byte) / 0x100;
	}
	return !v && (n_bytes == 1 || allow_zero_prefix || bytes[n_bytes - 1]);
}

/**
 * \brief Splits \p value like xap2_enc_split(), wrapping code operands at 24 bits.
 *
 * The program counter has 24 bits, so a code offset can also be encoded as
 * the value 2^24 away from it. Data operands are always encoded exactly.
 */
static bool xap2_enc_split_wrapped(st64 value, ut32 bits, ut8 n_bytes, bool allow_zero_prefix, RZ_NONNULL RZ_OUT ut8 *bytes) {
	if (xap2_enc_split(value, n_bytes, allow_zero_prefix, bytes)) {
		return true;
	}
	if (bits != XAP2_ENC_CODE_BITS) {
		return false;
	}
	st64 period = (st64)1 << XAP2_ENC_CODE_BITS;
	return xap2_enc_split(value - period, n_bytes, allow_zero_prefix, bytes) ||
		xap2_enc_split(value + period, n_bytes, allow_zero_prefix, bytes);
}

/**
 * \brief Writes the optional `unsigned` word, the prefixes and the instruction word.
 */
static void xap2_enc_emit(ut16 base, RZ_NONNULL const ut8 *bytes, ut8 n_bytes, bool is_unsigned, RZ_NONNULL RZ_OUT ut8 *out, RZ_NONNULL RZ_OUT size_t *size) {
	size_t pos = 0;
	if (is_unsigned) {
		rz_write_le16(out, XAP2_ENC_WORD_UNSIGNED);
		pos += XAP2_WORD_SIZE;
	}
	for (ut8 i = n_bytes - 1; i > 0; i--) {
		rz_write_le16(out + pos, (ut16)bytes[i] << 8);
		pos += XAP2_WORD_SIZE;
	}
	rz_write_le16(out + pos, base | ((ut16)bytes[0] << 8));
	*size = pos + XAP2_WORD_SIZE;
}

/**
 * \brief Encodes an instruction word with an operand of \p bits bits, with the fewest prefixes.
 *
 * \p value is read as a signed \p bits bits value: data operands are 16-bit,
 * code offsets 24-bit.
 */
static RzAsmAssembleStatus xap2_enc_operand(ut16 base, st64 value, ut32 bits, bool is_unsigned, RZ_NONNULL RZ_OUT ut8 *out, RZ_NONNULL RZ_OUT size_t *size, RZ_NULLABLE RZ_OUT char **error) {
	ut8 bytes[XAP2_MAX_PREFIXES + 1] = { 0 };
	st64 operand = xap2_enc_sext(value, bits);
	for (ut8 n_bytes = 1; n_bytes <= XAP2_MAX_PREFIXES + 1; n_bytes++) {
		if (xap2_enc_split_wrapped(operand, bits, n_bytes, false, bytes)) {
			xap2_enc_emit(base, bytes, n_bytes, is_unsigned, out, size);
			return RZ_ASM_ASSEMBLE_OK;
		}
	}
	return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "xap2: operand 0x%" PFMT64x " cannot be encoded", value);
}

/**
 * \brief Encodes a pc relative branch.
 *
 * The offset counts words from the instruction word, which moves with
 * every prefix: try the shortest encoding first. When no encoding fits, a
 * prefix of value 0 (0x0000) moves the instruction word by one, like the
 * CSR assembler does.
 */
static RzAsmAssembleStatus xap2_enc_relative(ut16 base, ut64 target, ut64 addr, RZ_NONNULL RZ_OUT ut8 *out, RZ_NONNULL RZ_OUT size_t *size, RZ_NULLABLE RZ_OUT char **error) {
	if (target % XAP2_WORD_SIZE) {
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "xap2: branch target 0x%" PFMT64x " is not word aligned", target);
	}
	ut64 target_word = target / XAP2_WORD_SIZE;
	if (target_word >> XAP2_ENC_CODE_BITS) {
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "xap2: branch target 0x%" PFMT64x " is out of the code space", target);
	}
	ut8 bytes[XAP2_MAX_PREFIXES + 1] = { 0 };
	for (ut8 pass = 0; pass < 2; pass++) {
		bool allow_zero_prefix = pass > 0;
		for (ut8 n_bytes = 1; n_bytes <= XAP2_MAX_PREFIXES + 1; n_bytes++) {
			ut64 word_addr = addr / XAP2_WORD_SIZE + n_bytes - 1;
			st64 offset = xap2_enc_sext((st64)(target_word - word_addr), XAP2_ENC_CODE_BITS);
			if (xap2_enc_split_wrapped(offset, XAP2_ENC_CODE_BITS, n_bytes, allow_zero_prefix, bytes)) {
				xap2_enc_emit(base, bytes, n_bytes, false, out, size);
				return RZ_ASM_ASSEMBLE_OK;
			}
		}
	}
	return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "xap2: branch target 0x%" PFMT64x " cannot be reached", target);
}

/**
 * \brief Returns the 2-bit code of AH, AL, X and Y, or -1.
 */
static st32 xap2_enc_reg(Xap2Register reg) {
	switch (reg) {
	case XAP2_REG_AH: return 0;
	case XAP2_REG_AL: return 1;
	case XAP2_REG_X: return 2;
	case XAP2_REG_Y: return 3;
	default: return -1;
	}
}

/**
 * \brief Returns the mode bits of a data or branch operand, or -1.
 */
static st32 xap2_enc_mode(RZ_NONNULL const Xap2Insn *insn) {
	switch (insn->mode) {
	case XAP2_OPERAND_IMMEDIATE:
	case XAP2_OPERAND_RELATIVE:
		return XAP2_ENC_MODE_IMMEDIATE;
	case XAP2_OPERAND_DIRECT:
		return XAP2_ENC_MODE_DIRECT;
	case XAP2_OPERAND_X_RELATIVE:
		return XAP2_ENC_MODE_X;
	case XAP2_OPERAND_INDEXED:
		return insn->index == XAP2_REG_X ? XAP2_ENC_MODE_X : XAP2_ENC_MODE_Y;
	default:
		return -1;
	}
}

/// opcode words, without operand and mode, of the instructions with a 2-bit register field
static const struct {
	Xap2Opcode opcode;
	ut16 base;
} xap2_encoding_bases[] = {
	{ XAP2_OP_LD, 0x10 },
	{ XAP2_OP_ST, 0x20 },
	{ XAP2_OP_ADD, 0x30 },
	{ XAP2_OP_ADDC, 0x40 },
	{ XAP2_OP_SUB, 0x50 },
	{ XAP2_OP_SUBC, 0x60 },
	{ XAP2_OP_NADD, 0x70 },
	{ XAP2_OP_CMP, 0x80 },
	{ XAP2_OP_OR, 0xb0 },
	{ XAP2_OP_AND, 0xc0 },
	{ XAP2_OP_XOR, 0xd0 },
	{ XAP2_OP_SMULT, 0x90 },
	{ XAP2_OP_UMULT, 0x90 },
	{ XAP2_OP_SDIV, 0x94 },
	{ XAP2_OP_UDIV, 0x94 },
	{ XAP2_OP_TST, 0x98 },
	{ XAP2_OP_BSR, 0x9c },
	{ XAP2_OP_ASL, 0xa0 },
	{ XAP2_OP_ASR, 0xa4 },
	{ XAP2_OP_LSR, 0xa4 },
	{ XAP2_OP_ROL, 0xa8 },
	{ XAP2_OP_ROR, 0xac },
	{ XAP2_OP_BGT, 0x20 },
	{ XAP2_OP_BGE, 0x24 },
	{ XAP2_OP_BLE, 0x28 },
	{ XAP2_OP_BCZ, 0x2c },
	{ XAP2_OP_BRA, 0xe0 },
	{ XAP2_OP_BLT, 0xe4 },
	{ XAP2_OP_BPL, 0xe8 },
	{ XAP2_OP_BMI, 0xec },
	{ XAP2_OP_BNE, 0xf0 },
	{ XAP2_OP_BEQ, 0xf4 },
	{ XAP2_OP_BCC, 0xf8 },
	{ XAP2_OP_BCS, 0xfc },
};

/**
 * \brief Returns the opcode word, without operand and mode, of the instructions with a 2-bit register field.
 */
static bool xap2_enc_base(Xap2Opcode opcode, RZ_NONNULL RZ_OUT ut16 *base) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(xap2_encoding_bases); i++) {
		if (xap2_encoding_bases[i].opcode == opcode) {
			*base = xap2_encoding_bases[i].base;
			return true;
		}
	}
	return false;
}

/**
 * \brief Returns the fixed word of the instructions without operands, or -1.
 */
static st32 xap2_enc_fixed_word(Xap2Opcode opcode) {
	switch (opcode) {
	case XAP2_OP_NOP: return XAP2_ENC_WORD_NOP;
	case XAP2_OP_BRK: return XAP2_ENC_WORD_BRK;
	case XAP2_OP_SLEEP: return XAP2_ENC_WORD_SLEEP;
	case XAP2_OP_SIF: return XAP2_ENC_WORD_SIF;
	case XAP2_OP_RTI: return XAP2_ENC_WORD_RTI;
	case XAP2_OP_RTS: return XAP2_ENC_WORD_RTS;
	case XAP2_OP_UNSIGNED: return XAP2_ENC_WORD_UNSIGNED;
	case XAP2_OP_BC: return XAP2_ENC_WORD_BC;
	case XAP2_OP_BC2: return XAP2_ENC_WORD_BC2;
	case XAP2_OP_BRXL: return XAP2_ENC_WORD_BRXL;
	default: return -1;
	}
}

static bool xap2_enc_is_branch(Xap2Opcode opcode) {
	return opcode == XAP2_OP_BSR || (opcode >= XAP2_OP_BRA && opcode <= XAP2_OP_BCZ);
}

static bool xap2_enc_is_unsigned(Xap2Opcode opcode) {
	return opcode == XAP2_OP_UMULT || opcode == XAP2_OP_UDIV || opcode == XAP2_OP_LSR;
}

/**
 * \brief Encodes st/ld FLAGS, UX, UY and XH, which only take @(offset, Y).
 */
static RzAsmAssembleStatus xap2_enc_special_ldst(RZ_NONNULL const Xap2Insn *insn, RZ_NONNULL RZ_OUT ut8 *out, RZ_NONNULL RZ_OUT size_t *size, RZ_NULLABLE RZ_OUT char **error) {
	ut16 base;
	switch (insn->reg) {
	case XAP2_REG_FLAGS: base = 0x1; break;
	case XAP2_REG_UX: base = 0x2; break;
	case XAP2_REG_UY: base = 0x3; break;
	default: base = 0xa; break;
	}
	if (insn->opcode == XAP2_OP_LD) {
		base += XAP2_ENC_SPECIAL_LD;
	}
	if (insn->mode != XAP2_OPERAND_INDEXED || insn->index != XAP2_REG_Y) {
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "xap2: %s only takes @(offset, Y)", xap2_register_name(insn->reg));
	}
	return xap2_enc_operand(base, insn->value, XAP2_ENC_DATA_BITS, false, out, size, error);
}

/**
 * \brief Encodes \p insn at \p addr, with the fewest prefixes.
 *
 * \param insn  The instruction; the size and prefix fields are ignored
 * \param addr  The byte address of the instruction
 * \param out   Receives the bytes, at least XAP2_INSN_MAX_SIZE of them
 * \param size  Receives the number of bytes
 * \param error When not NULL, receives the reason of a failure
 * \return RZ_ASM_ASSEMBLE_OK, or the reason why \p insn cannot be encoded
 */
RZ_IPI RzAsmAssembleStatus xap2_encode(RZ_NONNULL const Xap2Insn *insn, ut64 addr, RZ_NONNULL RZ_OUT ut8 *out, RZ_NONNULL RZ_OUT size_t *size, RZ_NULLABLE RZ_OUT char **error) {
	rz_return_val_if_fail(insn && out && size, RZ_ASM_ASSEMBLE_INTERNAL_ERROR);
	*size = 0;

	st32 fixed = xap2_enc_fixed_word(insn->opcode);
	if (fixed >= 0) {
		rz_write_le16(out, (ut16)fixed);
		*size = XAP2_WORD_SIZE;
		return RZ_ASM_ASSEMBLE_OK;
	}

	switch (insn->opcode) {
	case XAP2_OP_PREFIX:
		if (insn->value < 0 || insn->value > UT8_MAX) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "xap2: a prefix holds one byte");
		}
		rz_write_le16(out, (ut16)insn->value << 8);
		*size = XAP2_WORD_SIZE;
		return RZ_ASM_ASSEMBLE_OK;
	case XAP2_OP_PRINT:
		if (insn->value < 0 || insn->value > XAP2_ENC_PRINT_MAX) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "xap2: print takes #0..#0xf");
		}
		rz_write_le16(out, (insn->reg == XAP2_REG_X ? XAP2_ENC_PRINT_X : XAP2_ENC_PRINT_Y) | ((ut16)insn->value << 8));
		*size = XAP2_WORD_SIZE;
		return RZ_ASM_ASSEMBLE_OK;
	case XAP2_OP_TRAP: {
		if (insn->value < 0 || insn->value > UT8_MAX) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "xap2: trap takes #0..#0xff");
		}
		// the other operands of 0x??09 are unsigned, print, bc, bc2 and brxl
		Xap2Insn decoded = { 0 };
		ut8 word[XAP2_WORD_SIZE];
		rz_write_le16(word, XAP2_ENC_TRAP | ((ut16)insn->value << 8));
		if (!xap2_decode(&decoded, word, sizeof(word), addr) || decoded.opcode != XAP2_OP_TRAP) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "xap2: trap #0x%" PFMT32x " is the word of %s", (ut32)insn->value, xap2_mnemonic(decoded.opcode));
		}
		memcpy(out, word, sizeof(word));
		*size = XAP2_WORD_SIZE;
		return RZ_ASM_ASSEMBLE_OK;
	}
	case XAP2_OP_ENTER:
	case XAP2_OP_LEAVE:
	case XAP2_OP_ENTERL:
	case XAP2_OP_LEAVEL: {
		bool is_long = insn->opcode == XAP2_OP_ENTERL || insn->opcode == XAP2_OP_LEAVEL;
		st64 min = is_long ? 1 : 0;
		st64 max = is_long ? XAP2_ENC_FRAME_MAX + 1 : XAP2_ENC_FRAME_MAX;
		if (insn->value < min || insn->value > max) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "xap2: frame size 0x%" PFMT32x " out of range", (ut32)insn->value);
		}
		ut16 base = (insn->opcode == XAP2_OP_ENTER || insn->opcode == XAP2_OP_ENTERL) ? XAP2_ENC_ENTER : XAP2_ENC_LEAVE;
		st64 value = is_long ? -(st64)insn->value : insn->value;
		return xap2_enc_operand(base, value, XAP2_ENC_DATA_BITS, false, out, size, error);
	}
	default:
		break;
	}

	if ((insn->opcode == XAP2_OP_LD || insn->opcode == XAP2_OP_ST) && xap2_enc_reg(insn->reg) < 0) {
		return xap2_enc_special_ldst(insn, out, size, error);
	}

	ut16 base;
	st32 mode = xap2_enc_mode(insn);
	if (!xap2_enc_base(insn->opcode, &base) || mode < 0) {
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "xap2: invalid operands for %s", xap2_mnemonic(insn->opcode));
	}
	base |= (ut16)mode;

	if (xap2_enc_is_branch(insn->opcode)) {
		bool relative_only = insn->opcode >= XAP2_OP_BGT && insn->opcode <= XAP2_OP_BCZ;
		if ((relative_only && insn->mode != XAP2_OPERAND_RELATIVE) || insn->mode == XAP2_OPERAND_IMMEDIATE ||
			(insn->mode == XAP2_OPERAND_INDEXED && insn->index != XAP2_REG_Y)) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "xap2: invalid branch operand for %s", xap2_mnemonic(insn->opcode));
		}
		switch (insn->mode) {
		case XAP2_OPERAND_RELATIVE:
			return xap2_enc_relative(base, insn->target, addr, out, size, error);
		case XAP2_OPERAND_X_RELATIVE:
			return xap2_enc_operand(base, insn->value, XAP2_ENC_CODE_BITS, false, out, size, error);
		default:
			return xap2_enc_operand(base, insn->value, XAP2_ENC_DATA_BITS, false, out, size, error);
		}
	}

	if (insn->mode == XAP2_OPERAND_RELATIVE || insn->mode == XAP2_OPERAND_X_RELATIVE ||
		(insn->opcode == XAP2_OP_ST && insn->mode == XAP2_OPERAND_IMMEDIATE)) {
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "xap2: invalid operand for %s", xap2_mnemonic(insn->opcode));
	}
	if (insn->reg != XAP2_REG_NONE) {
		base |= (ut16)xap2_enc_reg(insn->reg) << 2;
	}
	return xap2_enc_operand(base, insn->value, XAP2_ENC_DATA_BITS, xap2_enc_is_unsigned(insn->opcode), out, size, error);
}

/**
 * \brief Parses a number: decimal, 0x hex or H'hex, with an optional sign.
 */
static bool xap2_asm_parse_number(RZ_NONNULL const char *text, RZ_NONNULL RZ_OUT st64 *value) {
	const char *p = text;
	bool negative = false;
	if (*p == '-' || *p == '+') {
		negative = *p == '-';
		p++;
	}
	int base = 10;
	if (!rz_str_ncasecmp(p, "0x", 2) || !rz_str_ncasecmp(p, "h'", 2)) {
		base = 16;
		p += 2;
	}
	if (!*p || !isxdigit((unsigned char)*p)) {
		return false;
	}
	char *end = NULL;
	errno = 0;
	ut64 number = strtoull(p, &end, base);
	if (errno || *end || number > ST32_MAX) {
		return false;
	}
	*value = negative ? -(st64)number : (st64)number;
	return true;
}

/**
 * \brief Parses a register name, case insensitive.
 */
static Xap2Register xap2_asm_parse_register(RZ_NONNULL const char *text) {
	for (Xap2Register reg = XAP2_REG_AH; reg <= XAP2_REG_UY; reg++) {
		if (!rz_str_casecmp(text, xap2_register_name(reg))) {
			return reg;
		}
	}
	return XAP2_REG_NONE;
}

/**
 * \brief Parses one operand: a register, `#imm`, `@address`, `@(offset, X|Y)` or a number.
 * \param text The operand text, trimmed in place
 * \param operand Where to write the operand
 * \return False when the text is no operand
 */
static bool xap2_asm_parse_operand(RZ_NONNULL char *text, RZ_NONNULL RZ_OUT Xap2AsmOperand *operand) {
	rz_str_trim(text);
	memset(operand, 0, sizeof(*operand));
	if (*text == '#') {
		operand->kind = XAP2_ASM_OPERAND_IMMEDIATE;
		char *number = text + 1;
		rz_str_trim(number);
		return xap2_asm_parse_number(number, &operand->value);
	}
	if (*text == '@') {
		char *inner = text + 1;
		rz_str_trim(inner);
		if (*inner != '(') {
			operand->kind = XAP2_ASM_OPERAND_DIRECT;
			return xap2_asm_parse_number(inner, &operand->value);
		}
		size_t length = strlen(inner);
		if (length < 2 || inner[length - 1] != ')') {
			return false;
		}
		inner[length - 1] = '\0';
		inner++;
		char *comma = strchr(inner, ',');
		if (!comma) {
			return false;
		}
		*comma = '\0';
		char *index = comma + 1;
		rz_str_trim(inner);
		rz_str_trim(index);
		operand->kind = XAP2_ASM_OPERAND_INDEXED;
		operand->reg = xap2_asm_parse_register(index);
		if (operand->reg != XAP2_REG_X && operand->reg != XAP2_REG_Y) {
			return false;
		}
		return xap2_asm_parse_number(inner, &operand->value);
	}
	operand->reg = xap2_asm_parse_register(text);
	if (operand->reg != XAP2_REG_NONE) {
		operand->kind = XAP2_ASM_OPERAND_REG;
		return true;
	}
	operand->kind = XAP2_ASM_OPERAND_NUMBER;
	return xap2_asm_parse_number(text, &operand->value);
}

/**
 * \brief Splits the operands at the commas outside parentheses.
 *
 * \return the number of operands, or -1 on a syntax error
 */
static st32 xap2_asm_parse_operands(RZ_NONNULL char *text, RZ_NONNULL RZ_OUT Xap2AsmOperand *operands) {
	rz_str_trim(text);
	if (!*text) {
		return 0;
	}
	st32 count = 0;
	ut32 depth = 0;
	char *start = text;
	for (char *p = text;; p++) {
		if (*p == '(') {
			depth++;
		} else if (*p == ')') {
			if (!depth) {
				return -1;
			}
			depth--;
		} else if ((*p == ',' && !depth) || !*p) {
			bool last = !*p;
			if (count == XAP2_ASM_MAX_OPERANDS) {
				return -1;
			}
			*p = '\0';
			if (!xap2_asm_parse_operand(start, &operands[count++])) {
				return -1;
			}
			if (last) {
				break;
			}
			start = p + 1;
		}
	}
	return depth ? -1 : count;
}

/**
 * \brief Sets the data operand of \p insn from a parsed operand.
 */
static bool xap2_asm_set_data_operand(RZ_NONNULL Xap2Insn *insn, RZ_NONNULL const Xap2AsmOperand *operand) {
	if (operand->value < XAP2_ENC_DATA_MIN || operand->value > XAP2_ENC_DATA_MAX) {
		return false;
	}
	insn->value = (st32)operand->value;
	switch (operand->kind) {
	case XAP2_ASM_OPERAND_IMMEDIATE:
		insn->mode = XAP2_OPERAND_IMMEDIATE;
		return true;
	case XAP2_ASM_OPERAND_DIRECT:
		insn->mode = XAP2_OPERAND_DIRECT;
		return operand->value >= 0;
	case XAP2_ASM_OPERAND_INDEXED:
		insn->mode = XAP2_OPERAND_INDEXED;
		insn->index = operand->reg;
		return true;
	default:
		return false;
	}
}

/**
 * \brief Sets the operand of a branch: `target`, `@address`, `@(offset, Y)` or `offset, X`.
 * \param insn The instruction to complete
 * \param operands The parsed operands
 * \param count Number of operands
 * \return False when the operands are no branch operand
 */
static bool xap2_asm_set_branch_operand(RZ_NONNULL Xap2Insn *insn, RZ_NONNULL const Xap2AsmOperand *operands, st32 count) {
	if (count == 2) {
		if (operands[0].kind != XAP2_ASM_OPERAND_NUMBER || operands[1].kind != XAP2_ASM_OPERAND_REG || operands[1].reg != XAP2_REG_X ||
			operands[0].value < XAP2_ENC_CODE_MIN || operands[0].value > XAP2_ENC_CODE_MAX) {
			return false;
		}
		insn->mode = XAP2_OPERAND_X_RELATIVE;
		insn->value = (st32)operands[0].value;
		return true;
	}
	if (count != 1) {
		return false;
	}
	if (operands[0].kind == XAP2_ASM_OPERAND_NUMBER) {
		if (operands[0].value < 0) {
			return false;
		}
		insn->mode = XAP2_OPERAND_RELATIVE;
		insn->target = (ut64)operands[0].value;
		return true;
	}
	return xap2_asm_set_data_operand(insn, &operands[0]);
}

/**
 * \brief Builds the instruction \p opcode from its parsed operands.
 */
static bool xap2_asm_build(RZ_NONNULL Xap2Insn *insn, Xap2Opcode opcode, RZ_NONNULL const Xap2AsmOperand *operands, st32 count) {
	insn->opcode = opcode;
	if (xap2_enc_fixed_word(opcode) >= 0) {
		return count == 0;
	}
	switch (opcode) {
	case XAP2_OP_PREFIX:
		if (count != 1 || (operands[0].kind != XAP2_ASM_OPERAND_NUMBER && operands[0].kind != XAP2_ASM_OPERAND_IMMEDIATE)) {
			return false;
		}
		insn->value = (st32)operands[0].value;
		return true;
	case XAP2_OP_PRINT:
		if (count != 2 || operands[0].kind != XAP2_ASM_OPERAND_REG || (operands[0].reg != XAP2_REG_X && operands[0].reg != XAP2_REG_Y) ||
			operands[1].kind != XAP2_ASM_OPERAND_IMMEDIATE) {
			return false;
		}
		insn->reg = operands[0].reg;
		insn->mode = XAP2_OPERAND_IMMEDIATE;
		insn->value = (st32)operands[1].value;
		return true;
	case XAP2_OP_TRAP:
		if (count != 1 || operands[0].kind != XAP2_ASM_OPERAND_IMMEDIATE) {
			return false;
		}
		insn->mode = XAP2_OPERAND_IMMEDIATE;
		insn->value = (st32)operands[0].value;
		return operands[0].value >= 0 && operands[0].value <= UT8_MAX;
	case XAP2_OP_ENTER:
	case XAP2_OP_ENTERL:
	case XAP2_OP_LEAVE:
	case XAP2_OP_LEAVEL:
		if (count != 1 || operands[0].kind != XAP2_ASM_OPERAND_IMMEDIATE) {
			return false;
		}
		insn->mode = XAP2_OPERAND_IMMEDIATE;
		insn->value = (st32)operands[0].value;
		return operands[0].value >= 0 && operands[0].value <= XAP2_ENC_DATA_MAX;
	case XAP2_OP_LD:
	case XAP2_OP_ST:
	case XAP2_OP_ADD:
	case XAP2_OP_ADDC:
	case XAP2_OP_SUB:
	case XAP2_OP_SUBC:
	case XAP2_OP_NADD:
	case XAP2_OP_CMP:
	case XAP2_OP_OR:
	case XAP2_OP_AND:
	case XAP2_OP_XOR:
		if (count != 2 || operands[0].kind != XAP2_ASM_OPERAND_REG) {
			return false;
		}
		insn->reg = operands[0].reg;
		if (opcode != XAP2_OP_LD && opcode != XAP2_OP_ST && xap2_enc_reg(insn->reg) < 0) {
			return false;
		}
		return xap2_asm_set_data_operand(insn, &operands[1]);
	case XAP2_OP_SMULT:
	case XAP2_OP_UMULT:
	case XAP2_OP_SDIV:
	case XAP2_OP_UDIV:
	case XAP2_OP_TST:
	case XAP2_OP_ASL:
	case XAP2_OP_ASR:
	case XAP2_OP_LSR:
	case XAP2_OP_ROL:
	case XAP2_OP_ROR:
		return count == 1 && xap2_asm_set_data_operand(insn, &operands[0]);
	default:
		return xap2_enc_is_branch(opcode) && xap2_asm_set_branch_operand(insn, operands, count);
	}
}

/**
 * \brief Assembles one XAP2 instruction.
 *
 * Branch targets are byte addresses, like the disassembler prints them.
 *
 * \param text  The instruction
 * \param addr  The byte address of the instruction
 * \param out   Receives the bytes, at least XAP2_INSN_MAX_SIZE of them
 * \param size  Receives the number of bytes
 * \param error When not NULL, receives the reason of a failure
 * \return RZ_ASM_ASSEMBLE_OK, or the reason of the failure
 */
RZ_IPI RzAsmAssembleStatus xap2_assemble(RZ_NONNULL const char *text, ut64 addr, RZ_NONNULL RZ_OUT ut8 *out, RZ_NONNULL RZ_OUT size_t *size, RZ_NULLABLE RZ_OUT char **error) {
	rz_return_val_if_fail(text && out && size, RZ_ASM_ASSEMBLE_INTERNAL_ERROR);
	*size = 0;
	char *copy = rz_str_dup(text);
	if (!copy) {
		return RZ_ASM_ASSEMBLE_INTERNAL_ERROR;
	}
	char *comment = strchr(copy, ';');
	if (comment) {
		*comment = '\0';
	}
	rz_str_trim(copy);

	char *args = copy;
	while (*args && !isspace((unsigned char)*args)) {
		args++;
	}
	if (*args) {
		*args++ = '\0';
	}

	Xap2Opcode opcode = XAP2_OP_INVALID;
	if (!rz_str_casecmp(copy, XAP2_ASM_LSL)) {
		// a left shift is the same for signed and unsigned values: the CSR assembler emits asl
		opcode = XAP2_OP_ASL;
	}
	for (Xap2Opcode i = XAP2_OP_NOP; i < XAP2_OP_COUNT && opcode == XAP2_OP_INVALID; i++) {
		if (!rz_str_casecmp(copy, xap2_mnemonic(i))) {
			opcode = i;
			break;
		}
	}
	if (opcode == XAP2_OP_INVALID) {
		RzAsmAssembleStatus status = rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION, "xap2: unknown instruction '%s'", copy);
		free(copy);
		return status;
	}

	Xap2AsmOperand operands[XAP2_ASM_MAX_OPERANDS] = { 0 };
	st32 count = xap2_asm_parse_operands(args, operands);
	Xap2Insn insn = { 0 };
	if (count < 0 || !xap2_asm_build(&insn, opcode, operands, count)) {
		RzAsmAssembleStatus status = rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "xap2: invalid operands for %s", xap2_mnemonic(opcode));
		free(copy);
		return status;
	}
	free(copy);
	return xap2_encode(&insn, addr, out, size, error);
}
