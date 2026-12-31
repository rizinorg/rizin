// SPDX-FileCopyrightText: 2012 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_DCPU16_H
#define RZ_DCPU16_H

#include <rz_util/rz_strbuf.h>

#define DCPU16_WORD_BYTES 2
#define DCPU16_MAX_SIZE   (3 * DCPU16_WORD_BYTES)
#define DCPU16_ADDR_BITS  17 // Rizin addresses the 64K words by byte.

// DCPU-16 v1.1. JSR is the only defined non-basic opcode (low ten bits 0x010).
typedef enum {
	DCPU16_INVALID,
	DCPU16_SET,
	DCPU16_ADD,
	DCPU16_SUB,
	DCPU16_MUL,
	DCPU16_DIV,
	DCPU16_MOD,
	DCPU16_SHL,
	DCPU16_SHR,
	DCPU16_AND,
	DCPU16_BOR,
	DCPU16_XOR,
	DCPU16_IFE,
	DCPU16_IFN,
	DCPU16_IFG,
	DCPU16_IFB,
	DCPU16_JSR = 0x10,
} Dcpu16Opcode;

typedef enum {
	DCPU16_REG = 0x00,
	DCPU16_INDIRECT = 0x08,
	DCPU16_INDEXED = 0x10,
	DCPU16_POP = 0x18,
	DCPU16_PEEK = 0x19,
	DCPU16_PUSH = 0x1a,
	DCPU16_SP = 0x1b,
	DCPU16_PC = 0x1c,
	DCPU16_O = 0x1d,
	DCPU16_MEMORY = 0x1e,
	DCPU16_LITERAL = 0x1f,
	DCPU16_SHORT = 0x20,
} Dcpu16OperandType;

typedef struct {
	Dcpu16OperandType type;
	const char *reg; ///< Register or address base, including SP for stack operands.
	ut16 value; ///< Literal, word address or displacement in words.
} Dcpu16Operand;

typedef struct {
	Dcpu16Opcode opcode;
	Dcpu16Operand a; ///< First operand of basic instructions.
	Dcpu16Operand b; ///< Source, or the sole operand of JSR.
} Dcpu16Instruction;

static inline bool dcpu16_needs_word(ut8 code) {
	return (code >= DCPU16_INDEXED && code < DCPU16_POP) ||
		code == DCPU16_MEMORY || code == DCPU16_LITERAL;
}

static inline bool dcpu16_is_memory(Dcpu16OperandType type) {
	return (type >= DCPU16_INDIRECT && type <= DCPU16_PUSH) || type == DCPU16_MEMORY;
}

static inline bool dcpu16_is_conditional(Dcpu16Opcode opcode) {
	return opcode >= DCPU16_IFE && opcode <= DCPU16_IFB;
}

static inline ut32 dcpu16_byte_addr(ut16 word) {
	return (ut32)word * DCPU16_WORD_BYTES;
}

RZ_IPI int dcpu16_instruction_size(ut16 word);
RZ_IPI int dcpu16_decode(RZ_OUT RZ_NONNULL Dcpu16Instruction *insn, RZ_NONNULL const ut8 *buf, int len);
RZ_IPI void dcpu16_format(RZ_NONNULL RzStrBuf *out, RZ_NONNULL const Dcpu16Instruction *insn);
RZ_IPI const char *dcpu16_mnemonic(Dcpu16Opcode opcode);
RZ_IPI int dcpu16_assemble(RZ_OUT RZ_NONNULL ut8 *out, RZ_NONNULL const char *text);

#endif
